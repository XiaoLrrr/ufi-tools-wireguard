//go:build !linux

package main

import "fmt"

func createKernelWireGuardLink(iface string) error {
	return fmt.Errorf("createKernelWireGuardLink 仅支持 Linux")
}

func deleteKernelLink(iface string) error {
	return fmt.Errorf("deleteKernelLink 仅支持 Linux")
}

func probeKernelWireGuard(testCreate bool) (bool, string) {
	return false, "non-linux"
}

func probeTunPath() string {
	return ""
}
