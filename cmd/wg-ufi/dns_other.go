//go:build !linux

package main

import "syscall"

func socketMarkControl(_ uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}
