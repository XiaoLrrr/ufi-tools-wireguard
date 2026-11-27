//go:build !linux

package main

import "fmt"

func runUserspaceDaemon(iface, uapiPath string, mtu int, logLevel int) error {
	return fmt.Errorf("userspace daemon 仅支持 Linux")
}
