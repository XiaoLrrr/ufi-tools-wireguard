//go:build linux

package main

import (
	"syscall"
)

func socketMarkControl(fwmark uint32) func(network, address string, c syscall.RawConn) error {
	if fwmark == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(fwmark))
		}); err != nil {
			return err
		}
		return sockErr
	}
}
