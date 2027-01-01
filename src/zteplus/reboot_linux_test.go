//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"reflect"
	"testing"
)

func TestPerformSystemRebootSyncsAndFallsBack(t *testing.T) {
	origSync := rebootSyncFn
	origRun := rebootRunCmd
	t.Cleanup(func() {
		rebootSyncFn = origSync
		rebootRunCmd = origRun
	})

	synced := false
	var tried [][]string
	rebootSyncFn = func() { synced = true }
	rebootRunCmd = func(_ context.Context, name string, args ...string) error {
		if !synced {
			t.Fatal("reboot command invoked before sync")
		}
		argv := append([]string{name}, args...)
		tried = append(tried, argv)
		if name == "/lxc/lxclower/bin/busybox" {
			return nil
		}
		return errors.New("not found")
	}

	if err := performSystemReboot(log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("performSystemReboot: %v", err)
	}
	want := [][]string{
		{"/sbin/reboot"},
		{"reboot"},
		{"/lxc/lxclower/bin/busybox", "reboot"},
	}
	if !reflect.DeepEqual(tried, want) {
		t.Fatalf("tried=%v want %v", tried, want)
	}
}
