//go:build !windows && !linux

package web

import "time"

func processCPUCount() int { return 0 }

func readProcess() (*time.Duration, *uint64) { return nil, nil }
