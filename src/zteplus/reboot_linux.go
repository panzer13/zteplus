//go:build linux

package main

import (
	"context"
	"errors"
	"log"
	"os/exec"
	"syscall"
	"time"
)

var (
	rebootSyncFn = syscall.Sync
	rebootRunCmd = func(ctx context.Context, name string, args ...string) error {
		return exec.CommandContext(ctx, name, args...).Run()
	}
	rebootCandidates = [][]string{
		{"/sbin/reboot"},
		{"reboot"},
		{"/lxc/lxclower/bin/busybox", "reboot"},
		{"/bin/busybox", "reboot"},
	}
	rebootLookPath = exec.LookPath
)

func systemRebootSupported() bool {
	for _, argv := range rebootCandidates {
		if len(argv) == 0 {
			continue
		}
		if _, err := rebootLookPath(argv[0]); err == nil {
			return true
		}
	}
	return false
}

func performSystemReboot(logger *log.Logger) error {
	rebootSyncFn()
	var lastErr error
	for _, argv := range rebootCandidates {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := rebootRunCmd(ctx, argv[0], argv[1:]...)
		cancel()
		if err == nil {
			if logger != nil {
				logger.Printf("system reboot triggered via %s", argv[0])
			}
			return nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no reboot command available")
	}
	return lastErr
}
