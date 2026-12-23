package web

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func processCPUCount() int {
	data, err := os.ReadFile("/proc/stat")
	if err == nil {
		count := 0
		for line := range strings.SplitSeq(string(data), "\n") {
			if len(line) > 3 && strings.HasPrefix(line, "cpu") && line[3] >= '0' && line[3] <= '9' {
				count++
			}
		}
		if count > 0 {
			return count
		}
	}
	return runtime.NumCPU()
}

func readProcess() (cpu *time.Duration, rss *uint64) {
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		value := time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
		cpu = &value
	}
	if data, err := os.ReadFile("/proc/self/statm"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 1 {
			if pages, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				value := pages * uint64(os.Getpagesize())
				rss = &value
			}
		}
	}
	return cpu, rss
}
