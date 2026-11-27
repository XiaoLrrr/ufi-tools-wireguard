//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func openAndroidTUN(iface string, mtu int) (tun.Device, error) {
	tdev, err := tun.CreateTUN(iface, mtu)
	if err == nil {
		return tdev, nil
	}

	// Fallback for Android devices that expose /dev/tun without /dev/net/tun
	const (
		iffTun   = 0x0001
		iffNoPi  = 0x1000
		tunSetIf = 0x400454ca
	)
	f, openErr := os.OpenFile("/dev/tun", os.O_RDWR, 0)
	if openErr != nil {
		return nil, fmt.Errorf("CreateTUN failed (%v) and /dev/tun fallback failed (%v)", err, openErr)
	}
	var ifr [40]byte
	copy(ifr[:16], iface)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTun | iffNoPi
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(tunSetIf), uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("TUNSETIFF on /dev/tun failed: %w", errno)
	}
	if err := syscall.SetNonblock(int(f.Fd()), true); err != nil {
		_ = f.Close()
		return nil, err
	}
	return tun.CreateTUNFromFile(f, mtu)
}

func runUserspaceDaemon(iface string, uapiPath string, mtu int, verbose bool) error {
	if mtu <= 0 {
		mtu = 1420
	}
	if uapiPath == "" {
		return fmt.Errorf("--uapi socket path is required for userspace daemon")
	}

	tdev, err := openAndroidTUN(iface, mtu)
	if err != nil {
		return err
	}

	realName, err := tdev.Name()
	if err == nil && realName != "" {
		iface = realName
	}

	logLevel := device.LogLevelError
	if verbose {
		logLevel = device.LogLevelVerbose
	}
	logger := device.NewLogger(logLevel, fmt.Sprintf("(%s) ", iface))

	dev := device.NewDevice(tdev, conn.NewDefaultBind(), logger)

	if err := os.MkdirAll(filepath.Dir(uapiPath), 0o755); err != nil {
		dev.Close()
		return fmt.Errorf("mkdir uapi dir: %w", err)
	}
	_ = os.Remove(uapiPath)

	unixListener, err := net.Listen("unix", uapiPath)
	if err != nil {
		dev.Close()
		return fmt.Errorf("listen uapi unix socket %s: %w", uapiPath, err)
	}
	_ = os.Chmod(uapiPath, 0o600)

	errs := make(chan error, 1)
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		for {
			c, err := unixListener.Accept()
			if err != nil {
				errs <- err
				return
			}
			go dev.IpcHandle(c)
		}
	}()

	logger.Verbosef("userspace wireguard daemon started: iface=%s uapi=%s mtu=%d", iface, uapiPath, mtu)

	select {
	case <-term:
	case <-errs:
	case <-dev.Wait():
	}

	_ = unixListener.Close()
	dev.Close()
	_ = os.Remove(uapiPath)
	return nil
}
