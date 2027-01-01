//go:build !linux

package main

import (
	"errors"
	"log"
)

func systemRebootSupported() bool { return false }

func performSystemReboot(logger *log.Logger) error {
	return errors.New("system reboot is only supported on Linux routers")
}
