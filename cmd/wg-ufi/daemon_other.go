//go:build !linux

package main

import "fmt"

func runUserspaceDaemon(_ string, _ string, _ int, _ bool) error {
	return fmt.Errorf("userspace daemon is only supported on Linux")
}
