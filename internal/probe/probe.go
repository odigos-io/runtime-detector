package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"runtime"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/odigos-io/runtime-detector/internal/common"
	"github.com/odigos-io/runtime-detector/internal/proc"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64,s390x -cc clang -cflags $CFLAGS bpf ./ebpf/detector.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64,s390x -cc clang -cflags $CFLAGS bpf_no_btf ./ebpf/detector.bpf.c -- -DNO_BTF -DBPF_NO_PRESERVE_ACCESS_INDEX

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64,s390x -cc clang -cflags $CFLAGS bpf_small ./ebpf/detector.bpf.c -- -DSMALL_PROGRAM
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64,s390x -cc clang -cflags $CFLAGS bpf_small_no_btf ./ebpf/detector.bpf.c -- -DNO_BTF -DBPF_NO_PRESERVE_ACCESS_INDEX -DSMALL_PROGRAM

type Probe struct {
	logger *slog.Logger
	c      *ebpf.Collection
	links  []link.Link
	reader *perf.Reader

	// the consumer of process events supplied by the probe
	consumer common.ProcessesFilter

	envPrefixFilter   string
	openFilesToTrack  []string
	execFilesToFilter map[string]struct{}
	btfDisabled       bool

	// pendingPIDsToTrack holds the PIDs that should be tracked by the probe,
	// since TrackPIDs can be called before the probe is fully loaded and the eBPF collection is not available yet.
	// Once the probe is loaded, these PIDs will be written to the eBPF map and tracked properly.
	pendingPIDsToTrack []int
	mu                 sync.Mutex

	// for testing purposes, allowing to override the attach function.
	attachTracepointFn func(group, name string, prog *ebpf.Program, opts *link.TracepointOptions) (link.Link, error)
}

type processEvent struct {
	Type           common.EventType
	Pid            uint32
	EnvPrefixFound bool
}

const (
	PerfBufferDefaultSizeInPages = 128

	eventsMapName                = "events"
	execveSyscallProgramName     = "tracepoint__syscalls__sys_enter_execve"
	execveSyscallExitProgramName = "tracepoint__syscalls__sys_exit_execve"
	processForkNoBTFProgramName  = "tracepoint__sched__sched_process_fork"
	processForkProgramName       = "tracepoint_btf__sched__sched_process_fork"
	processExitProgramName       = "tracepoint__sched__sched_process_exit"
	processExecProgramName       = "tracepoint__sched__sched_process_exec"
	pidToContainerPIDMapName     = "user_pid_to_container_pid"
	envPrefixMapName             = "env_prefix"

	openSyscallProgramName        = "tracepoint__syscalls__sys_enter_open"
	openSyscallExitProgramName    = "tracepoint__syscalls__sys_exit_open"
	openatSyscallProgramName      = "tracepoint__syscalls__sys_enter_openat"
	openatSyscallExitProgramName  = "tracepoint__syscalls__sys_exit_openat"
	openat2SyscallProgramName     = "tracepoint__syscalls__sys_enter_openat2"
	openat2SyscallExitProgramName = "tracepoint__syscalls__sys_exit_openat2"
	openTrackingFilenameMapName   = "files_open_to_track"

	execFilesToFilterMapName = "exec_files_to_filter"
	detectorConfigMapName    = "detector_config"
	trackedPidsMapName       = "tracked_pids_to_ns_pids"
)

type Config struct {
	// EnvPrefixFilter can be used to filter the events based on the environment variables
	// set for the process. If one of the environment variables key matches the prefix,
	// the event will be reported.
	// If the value is empty, no filtering will be done based on the environment variables.
	EnvPrefixFilter string

	// OpenFilesToTrack is a list of files that should be tracked by the probe.
	// For the tracked process, any open operation on these files will be reported.
	OpenFilesToTrack []string

	// ExecFilesToFilter is a list of full paths to executables that should be ignored by the probe.
	// If a process is executed by one of these files, the event will not be reported.
	// removing duplication is in the responsibility of the caller.
	ExecFilesToFilter map[string]struct{}
}

func New(logger *slog.Logger, f common.ProcessesFilter, config Config) *Probe {
	return &Probe{
		logger:             logger,
		consumer:           f,
		envPrefixFilter:    config.EnvPrefixFilter,
		openFilesToTrack:   config.OpenFilesToTrack,
		execFilesToFilter:  config.ExecFilesToFilter,
		attachTracepointFn: link.Tracepoint,
	}
}

func (p *Probe) LoadAndAttach() error {
	// find the PID namespace inode
	pidNS, err := proc.GetHostPIDNameSpaceIndoe()
	if err != nil {
		p.logger.Warn(
			"failed to get host pid namespace. Processes will be reported with the host pid namespace "+
				"assuming the host /proc dir is mounted and we can examine the reported events correctly",
			"error", err,
		)
		// making sure the pid ns is set to 0, indicating the eBPF programs to report the host/root ns PID
		pidNS = 0
	}

	if err := p.load(pidNS); err != nil {
		return fmt.Errorf("can't load probe: %w", err)
	}

	if err := p.attach(); err != nil {
		return fmt.Errorf("can't attach probe: %w", err)
	}

	// TrackPIDs might be called before the probe is fully loaded,
	// in that case we need to write the pending PIDs to the map now that the probe is loaded
	p.mu.Lock()
	pending := p.pendingPIDsToTrack
	p.pendingPIDsToTrack = nil
	p.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	err = p.writePIDsToMap(pending)
	if err != nil {
		return fmt.Errorf("can't write pending PIDs to map: %w", err)
	}

	return nil
}

// setConfigMapSpec rewrites the config map in the eBPF collection spec with the provided values
// to the probe. If the kernel supports read-only maps, it sets the map to be read-only.
func (p *Probe) setConfigMapSpec(spec *ebpf.CollectionSpec, ns uint32) error {
	ms, ok := spec.Maps[detectorConfigMapName]
	if !ok {
		return fmt.Errorf("map %s not found", detectorConfigMapName)
	}

	if len(p.openFilesToTrack) > math.MaxUint8 {
		return fmt.Errorf("too many files to track: provided %d, max allowed %d", len(p.openFilesToTrack), math.MaxUint8)
	}

	if len(p.execFilesToFilter) > math.MaxUint8 {
		return fmt.Errorf("too many files to track: provided %d, max allowed %d", len(p.execFilesToFilter), math.MaxUint8)
	}

	key := uint32(0)
	value := bpfDetectorConfigT{
		ConfiguredPidNsInode: ns,
		NumOpenPathsToTrack:  uint8(len(p.openFilesToTrack)),
		NumExecPathsToFilter: uint8(len(p.execFilesToFilter)),
	}

	ms.Contents = []ebpf.MapKV{
		{
			Key:   key,
			Value: value,
		},
	}

	if err := features.HaveMapFlag(features.BPF_F_RDONLY_PROG); err == nil {
		// If the kernel supports BPF_F_RDONLY_PROG, we can set the map
		// to be read-only - this is supported from kernel 5.2 and later.
		// This is done to approximate the behavior of `const volatile` variables usually declared in eBPF programs.
		// Theses are created using a `.rodata` section which is turned into a read-only map.
		// Here we're creating the same behavior only when the kernel supports it and avoiding loading errors on older kernels.
		ms.Flags |= features.BPF_F_RDONLY_PROG
	}

	return nil
}

func (p *Probe) createCollection(spec *ebpf.CollectionSpec, ns uint32) (*ebpf.Collection, error) {
	err := p.setConfigMapSpec(spec, ns)
	if err != nil {
		return nil, fmt.Errorf("can't rewrite constants: %w", err)
	}

	if len(p.openFilesToTrack) == 0 {
		// if there are no files to track for open, avoid loading the openat program
		delete(spec.Programs, openSyscallProgramName)
		delete(spec.Programs, openatSyscallProgramName)
		delete(spec.Programs, openat2SyscallProgramName)
		delete(spec.Programs, openSyscallExitProgramName)
		delete(spec.Programs, openatSyscallExitProgramName)
		delete(spec.Programs, openat2SyscallExitProgramName)
	}

	c, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier error %w", ve)
		}
		return nil, err
	}
	return c, nil
}

func (p *Probe) load(ns uint32) error {
	// Allow the current process to lock memory for eBPF resources.
	if err := rlimit.RemoveMemlock(); err != nil {
		p.logger.Warn("failed to remove memlock limit, this might cause failures in loading eBPF maps", "error", err)
	}

	withBTFSpecFn := loadBpf
	withoutBTFSpecFn := loadBpf_no_btf
	smallProgRequired := (features.HaveBoundedLoops() != nil)
	if smallProgRequired {
		p.logger.Warn("kernel does not support bounded loops, loading small eBPF program")
		withBTFSpecFn = loadBpf_small
		withoutBTFSpecFn = loadBpf_small_no_btf
	}

	spec, err := withBTFSpecFn()
	if err != nil {
		return err
	}

	c, err := p.createCollection(spec, ns)
	if err != nil {
		if !errors.Is(err, ebpf.ErrNotSupported) {
			return fmt.Errorf("can't create eBPF collection: %w", err)
		}

		// BTF is not supported, fallback to eBPF without BTF
		p.logger.Warn("BTF not supported, loading eBPF without BTF, some of the features will be disabled", "error", err)
		p.btfDisabled = true
		spec, err = withoutBTFSpecFn()
		if err != nil {
			return err
		}

		c, err = p.createCollection(spec, ns)
		if err != nil {
			return fmt.Errorf("can't create eBPF collection: %w", err)
		}
	}

	p.c = c

	err = p.setEnvPrefixFilter()
	if err != nil {
		return fmt.Errorf("can't set env prefix filter: %w", err)
	}

	err = p.setFilenamesToTrackWhenOpened()
	if err != nil {
		return fmt.Errorf("can't set filenames to track for open: %w", err)
	}

	err = p.setExecFilenamesToIgnore()
	if err != nil {
		return fmt.Errorf("can't set exec filenames to ignore: %w", err)
	}

	p.logger.Info("eBPF probes loaded", "env prefix filter", p.envPrefixFilter)
	return nil
}

func (p *Probe) attach() error {
	if p.c == nil {
		return errors.New("no eBPF collection loaded")
	}

	if p.attachTracepointFn == nil {
		p.attachTracepointFn = link.Tracepoint
	}

	reader, err := perf.NewReader(p.c.Maps[eventsMapName], PerfBufferDefaultSizeInPages*os.Getpagesize())
	if err != nil {
		return fmt.Errorf("can't create perf reader: %w", err)
	}
	p.reader = reader

	// try to attach to the syscall entry point of execve first
	l, err := p.attachTracepointFn("syscalls", "sys_enter_execve", p.c.Programs[execveSyscallProgramName], nil)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("can't attach probe sys_enter_execve: %w", err)
		}
		// as a fallback for old kernels that don't have the sys_enter_execve tracepoint, try to attach to sched_process_exec tracepoint
		// which is available in older kernels. this comes with the limitation that we won't be able to apply the env-prefix filter for exec events.
		fallbackLink, fallbackErr := p.attachTracepointFn("sched", "sched_process_exec", p.c.Programs[processExecProgramName], nil)
		if fallbackErr != nil {
			return fmt.Errorf("can't attach probe to sys_enter_execve: %w, also failed to attach to sched_process_exec: %w", err, fallbackErr)
		}
		p.logger.Warn(
			"syscalls/sys_enter_execve tracepoint is unavailable on this kernel; "+
				"falling back to the sched/sched_process_exec tracepoint for exec detection. "+
				"In this mode the eBPF program cannot pre-filter execs by env-prefix, so every process "+
				"exec is forwarded to user space (higher overhead), and fork/file-open events are not "+
				"env-prefix filtered.",
			"envPrefixFilter", p.envPrefixFilter,
		)
		p.links = append(p.links, fallbackLink)
	} else {
		// if we managed to attach to the entry point of execve, we need to attach to its return point as well.
		p.links = append(p.links, l)
		l, err = p.attachTracepointFn("syscalls", "sys_exit_execve", p.c.Programs[execveSyscallExitProgramName], nil)
		if err != nil {
			return fmt.Errorf("can't attach probe sys_exit_execve: %w", err)
		}
		p.links = append(p.links, l)
	}

	l, err = p.attachTracepointFn("sched", "sched_process_exit", p.c.Programs[processExitProgramName], nil)
	if err != nil {
		return fmt.Errorf("can't attach probe sched_process_exit: %w", err)
	}
	p.links = append(p.links, l)

	// attach to sched_process_fork tracepoint, first try the version with BTF
	if prog, ok := p.c.Programs[processForkProgramName]; ok {
		// attach to raw tracepoint (we have BTF)
		l, err = link.AttachRawTracepoint((link.RawTracepointOptions{
			Program: prog,
			Name:    "sched_process_fork",
		}))
		if err != nil {
			return fmt.Errorf("can't attach raw tracepoint sched_process_fork: %w", err)
		}
		p.links = append(p.links, l)
	} else {
		// fallback to tracepoint without BTF
		prog, ok := p.c.Programs[processForkNoBTFProgramName]
		if !ok {
			return errors.New("sched_process_fork program not found")
		}

		l, err = p.attachTracepointFn("sched", "sched_process_fork", prog, nil)
		if err != nil {
			return fmt.Errorf("can't attach probe sched_process_fork (no BTF): %w", err)
		}
		p.links = append(p.links, l)
	}

	if len(p.openFilesToTrack) > 0 {
		err = p.attachOpenPrograms()
		if err != nil {
			return fmt.Errorf("failed to attach file open tracking programs: %w", err)
		}
	}

	return nil
}

func (p *Probe) attachOpenPrograms() error {
	var err error
	var l link.Link

	// attach to open syscall
	// open() is not present on arm64
	if runtime.GOARCH != "arm64" {
		l, err = p.attachTracepointFn("syscalls", "sys_enter_open", p.c.Programs[openSyscallProgramName], nil)
		if err != nil {
			return fmt.Errorf("can't attach probe sys_enter_open: %w", err)
		}
		p.links = append(p.links, l)
		l, err = p.attachTracepointFn("syscalls", "sys_exit_open", p.c.Programs[openSyscallExitProgramName], nil)
		if err != nil {
			return fmt.Errorf("can't attach probe sys_exit_open: %w", err)
		}
		p.links = append(p.links, l)
	}

	// attach to openat syscall
	l, err = p.attachTracepointFn("syscalls", "sys_enter_openat", p.c.Programs[openatSyscallProgramName], nil)
	if err != nil {
		return fmt.Errorf("can't attach probe sys_enter_openat: %w", err)
	}
	p.links = append(p.links, l)
	l, err = p.attachTracepointFn("syscalls", "sys_exit_openat", p.c.Programs[openatSyscallExitProgramName], nil)
	if err != nil {
		return fmt.Errorf("can't attach probe sys_exit_openat: %w", err)
	}
	p.links = append(p.links, l)

	// attach to openat2 syscall which is optional here
	// since linux v5.5 support openat2(2), commit fddb5d430ad9 ("open: introduce openat2(2) syscall")
	l, err = p.attachTracepointFn("syscalls", "sys_enter_openat2", p.c.Programs[openat2SyscallProgramName], nil)
	if err != nil {
		p.logger.Debug("failed to attch openat2 tracepoint")
		return nil
	}
	p.links = append(p.links, l)
	l, err = p.attachTracepointFn("syscalls", "sys_exit_openat2", p.c.Programs[openat2SyscallExitProgramName], nil)
	if err != nil {
		p.logger.Debug("failed to attch openat2 tracepoint")
	}
	p.links = append(p.links, l)
	return nil
}

func (p *Probe) Close() error {
	var err error

	for _, l := range p.links {
		if e := l.Close(); e != nil {
			err = errors.Join(err, e)
		}
	}

	if p.c != nil {
		p.c.Close()
	}

	if p.reader != nil {
		err = errors.Join(err, p.reader.Close())
	}

	if p.consumer != nil {
		err = errors.Join(err, p.consumer.Close())
	}

	return err
}

func parseProcessEventInto(record *perf.Record, event *processEvent) error {
	if len(record.RawSample) < 9 {
		return errors.New("record.RawSample is too short")
	}

	event.Type = common.EventType(binary.NativeEndian.Uint32(record.RawSample[0:4]))
	event.Pid = binary.NativeEndian.Uint32(record.RawSample[4:8])
	event.EnvPrefixFound = record.RawSample[8] != 0

	return nil
}

func (p *Probe) GetContainerPID(pid int) (int, error) {
	m := p.c.Maps[pidToContainerPIDMapName]
	var containerPID uint32
	err := m.Lookup(uint32(pid), &containerPID)
	if err != nil {
		return 0, fmt.Errorf("can't lookup container PID: %w", err)
	}

	return int(containerPID), nil
}

func (p *Probe) TrackPIDs(pids []int) error {
	p.mu.Lock()
	if p.c == nil {
		// probe is not fully loaded yet,
		// store the PIDs in the pending list to be written to the map once the probe is loaded
		p.pendingPIDsToTrack = append(p.pendingPIDsToTrack, pids...)
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()

	// probe is loaded, write the PIDs to the map to be tracked by the probe
	return p.writePIDsToMap(pids)
}

func (p *Probe) writePIDsToMap(pids []int) error {
	if p.c == nil {
		return errors.New("eBPF collection is not loaded")
	}

	m, ok := p.c.Maps[pidToContainerPIDMapName]
	if !ok {
		return errors.New("eBPF maps are not loaded")
	}

	keys := make([]uint32, len(pids))
	for i, pid := range pids {
		keys[i] = uint32(pid)
	}

	// The values are zeros, as we don't know the container PID at this point, just letting
	// the eBPF program know that we are interested in these PIDs
	_, err := m.BatchUpdate(keys, make([]uint32, len(pids)), &ebpf.BatchOptions{})
	if err != nil {
		if errors.Is(err, ebpf.ErrNotSupported) {
			// Batch update is supported only on kernels >= 5.6
			// Fallback to single updates
			for i := range keys {
				err = m.Update(keys[i], uint32(0), ebpf.MapUpdateFlags(0))
				if err != nil {
					return fmt.Errorf("can't update single entry in PIDs map: %w", err)
				}
			}
		} else {
			return fmt.Errorf("can't batch update PIDs: %w", err)
		}
	}
	return nil
}

func (p *Probe) ReadEvents(ctx context.Context) {
	var record perf.Record
	var event processEvent

LOOP:
	for {
		select {
		case <-ctx.Done():
			p.logger.Info("context cancelled, stopping probe")
			break LOOP
		default:
			err := p.reader.ReadInto(&record)
			if err != nil {
				if errors.Is(err, perf.ErrClosed) {
					p.logger.Info("perf reader closed, no more notifications will be received")
					break LOOP
				}
				p.logger.Error("failed to read record", "error", err)
			}

			if record.LostSamples != 0 {
				p.logger.Error("lost samples", "count", record.LostSamples)
			}

			if len(record.RawSample) < 9 {
				p.logger.Error("record.RawSample is too short", "length", len(record.RawSample))
				continue
			}

			err = parseProcessEventInto(&record, &event)
			if err != nil {
				p.logger.Error("failed to parse event", "error", err)
				continue
			}

			switch event.Type {
			case common.EventTypeExec:
				p.consumer.Add(common.PIDEvent{Pid: int(event.Pid), Type: common.EventTypeExec, EnvPrefixFound: event.EnvPrefixFound})
			case common.EventTypeFork:
				if !p.btfDisabled {
					// BTF is enabled, we can trust the event is a relevant process being created
					p.consumer.Add(common.PIDEvent{Pid: int(event.Pid), Type: common.EventTypeFork})
				} else {
					// BTF is disabled, we need to check if the PID is a process or thread
					isProcess, err := proc.IsProcess(int(event.Pid))
					if err == nil && isProcess {
						p.consumer.Add(common.PIDEvent{Pid: int(event.Pid), Type: common.EventTypeFork})
					}
				}
			case common.EventTypeFileOpen:
				if len(p.openFilesToTrack) > 0 {
					p.consumer.Add(common.PIDEvent{Pid: int(event.Pid), Type: common.EventTypeFileOpen})
				}
			case common.EventTypeExit:
				p.consumer.Remove(int(event.Pid))
			default:
				p.logger.Error("unknown event type", "type", event.Type)
			}
		}
	}
}
