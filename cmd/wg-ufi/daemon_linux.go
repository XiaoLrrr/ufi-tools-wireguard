//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func runUserspaceDaemon(iface, uapiPath string, mtu int, logLevel int) error {
	// Ensure /dev/net/tun exists on Android devices that only expose /dev/tun
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		if _, err2 := os.Stat("/dev/tun"); err2 == nil {
			_ = os.MkdirAll("/dev/net", 0o755)
			_ = os.Symlink("/dev/tun", "/dev/net/tun")
		}
	}

	if mtu <= 0 {
		mtu = device.DefaultMTU
	}
	tdev, err := tun.CreateTUN(iface, mtu)
	if err != nil {
		return fmt.Errorf("创建 TUN 接口 %s 失败: %w", iface, err)
	}
	realName, err := tdev.Name()
	if err == nil && realName != "" {
		iface = realName
	}

	logger := device.NewLogger(logLevel, fmt.Sprintf("(%s) ", iface))
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), logger)

	if err := os.MkdirAll(filepath.Dir(uapiPath), 0o755); err != nil {
		dev.Close()
		return fmt.Errorf("创建 UAPI 目录失败: %w", err)
	}
	_ = os.Remove(uapiPath)
	ln, err := net.Listen("unix", uapiPath)
	if err != nil {
		dev.Close()
		return fmt.Errorf("监听 UAPI Socket (%s) 失败: %w", uapiPath, err)
	}
	_ = os.Chmod(uapiPath, 0o600)

	errs := make(chan error, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				errs <- err
				return
			}
			go dev.IpcHandle(c)
		}
	}()

	logger.Verbosef("wg-ufi userspace daemon started: iface=%s uapi=%s mtu=%d", iface, uapiPath, mtu)

	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	select {
	case <-term:
	case <-errs:
	case <-dev.Wait():
	}

	_ = ln.Close()
	_ = os.Remove(uapiPath)
	dev.Close()
	return nil
}
