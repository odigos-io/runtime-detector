#ifndef __VMLINUX_H_ARCH__
#define __VMLINUX_H_ARCH__

// s390x (IBM Z / LinuxONE) is big-endian and lays out pt_regs and other kernel types
// differently, so it gets its own kernel type dump (bpftool btf dump of a RHEL 9 s390x
// kernel). Every other target keeps the original dump; CO-RE relocates field offsets.
#if defined(__TARGET_ARCH_s390)
#include "vmlinux_s390x.h"
#else
#include "vmlinux_default.h"
#endif

#endif /* __VMLINUX_H_ARCH__ */
