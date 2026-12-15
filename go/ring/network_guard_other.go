//go:build !linux

package ring

import "errors"

// InstallModuleNetworkGuard is only supported on Linux.
func InstallModuleNetworkGuard() error {
	return errors.New("module network isolation is unavailable on this platform")
}

// HardenProcessNonDumpable is a no-op on non-Linux platforms.
func HardenProcessNonDumpable() error { return nil }
