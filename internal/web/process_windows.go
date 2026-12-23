package web

import (
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	getProcessorCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetActiveProcessorCount")
	getProcessMemory  = windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo")
)

type processMemoryCounters struct {
	Size, PageFaultCount                     uint32
	PeakWorkingSet, WorkingSet               uintptr
	QuotaPeakPagedPool, QuotaPagedPool       uintptr
	QuotaPeakNonPagedPool, QuotaNonPagedPool uintptr
	Pagefile, PeakPagefile                   uintptr
}

func processCPUCount() int {
	if count, _, _ := getProcessorCount.Call(0xffff); count > 0 {
		return int(count)
	}
	return runtime.NumCPU()
}

func readProcess() (cpu *time.Duration, rss *uint64) {
	handle := windows.CurrentProcess()
	var created, exited, kernel, user syscall.Filetime
	if syscall.GetProcessTimes(syscall.Handle(handle), &created, &exited, &kernel, &user) == nil {
		kernelTicks := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
		userTicks := uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
		value := time.Duration(kernelTicks+userTicks) * 100 * time.Nanosecond
		cpu = &value
	}
	var mem processMemoryCounters
	mem.Size = uint32(unsafe.Sizeof(mem))
	if ok, _, _ := getProcessMemory.Call(uintptr(handle), uintptr(unsafe.Pointer(&mem)), uintptr(mem.Size)); ok != 0 {
		value := uint64(mem.WorkingSet)
		rss = &value
	}
	return cpu, rss
}
