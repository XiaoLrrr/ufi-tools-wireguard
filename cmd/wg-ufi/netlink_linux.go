//go:build linux

package main

import (
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	iflaIfName   = 3
	iflaLinkInfo = 18
	iflaInfoKind = 1
	nlaFNested   = 0x8000
)

func align4(n int) int {
	return (n + 3) &^ 3
}

func appendAttr(buf []byte, attrType uint16, payload []byte) []byte {
	attrLen := 4 + len(payload)
	padded := align4(attrLen)
	start := len(buf)
	buf = append(buf, make([]byte, padded)...)
	binary.LittleEndian.PutUint16(buf[start:start+2], uint16(attrLen))
	binary.LittleEndian.PutUint16(buf[start+2:start+4], attrType)
	copy(buf[start+4:], payload)
	return buf
}

func sendNetlinkRoute(msgType uint16, flags uint16, attrs []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, sa); err != nil {
		return err
	}

	// nlmsghdr (16) + ifinfomsg (16) + attrs
	totalLen := 16 + 16 + len(attrs)
	msg := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint16(msg[4:6], msgType)
	binary.LittleEndian.PutUint16(msg[6:8], flags)
	binary.LittleEndian.PutUint32(msg[8:12], 1) // seq
	binary.LittleEndian.PutUint32(msg[12:16], 0)
	// ifinfomsg is all zeros (AF_UNSPEC)
	copy(msg[32:], attrs)

	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	resp := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, resp, 0)
	if err != nil {
		return err
	}
	if n < 20 {
		return fmt.Errorf("netlink 响应过短 (%d 字节)", n)
	}
	rType := binary.LittleEndian.Uint16(resp[4:6])
	if rType == unix.NLMSG_ERROR {
		errCode := int32(binary.LittleEndian.Uint32(resp[16:20]))
		if errCode == 0 {
			return nil
		}
		return syscall.Errno(-errCode)
	}
	return nil
}

func createKernelWireGuardLink(iface string) error {
	var info []byte
	info = appendAttr(info, iflaInfoKind, append([]byte("wireguard"), 0))

	var attrs []byte
	attrs = appendAttr(attrs, iflaIfName, append([]byte(iface), 0))
	attrs = appendAttr(attrs, iflaLinkInfo|nlaFNested, info)

	flags := uint16(unix.NLM_F_REQUEST | unix.NLM_F_ACK | unix.NLM_F_CREATE | unix.NLM_F_EXCL)
	err := sendNetlinkRoute(unix.RTM_NEWLINK, flags, attrs)
	if errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

func deleteKernelLink(iface string) error {
	var attrs []byte
	attrs = appendAttr(attrs, iflaIfName, append([]byte(iface), 0))
	flags := uint16(unix.NLM_F_REQUEST | unix.NLM_F_ACK)
	err := sendNetlinkRoute(unix.RTM_DELLINK, flags, attrs)
	if errors.Is(err, syscall.ENODEV) {
		return nil
	}
	return err
}

func probeKernelWireGuard(testCreate bool) (bool, string) {
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		return true, "/sys/module/wireguard"
	}
	if f, err := os.Open("/proc/config.gz"); err == nil {
		defer f.Close()
		if gz, err := gzip.NewReader(f); err == nil {
			defer gz.Close()
			if data, err := io.ReadAll(gz); err == nil {
				s := string(data)
				if strings.Contains(s, "CONFIG_WIREGUARD=y") {
					return true, "CONFIG_WIREGUARD=y"
				}
				if strings.Contains(s, "CONFIG_WIREGUARD=m") {
					return true, "CONFIG_WIREGUARD=m"
				}
			}
		}
	}
	if testCreate {
		const probeIf = "wg_ufi_prb"
		if err := createKernelWireGuardLink(probeIf); err == nil {
			_ = deleteKernelLink(probeIf)
			return true, "netlink_create_ok"
		}
	}
	return false, "unsupported"
}

func probeTunPath() string {
	for _, p := range []string{"/dev/net/tun", "/dev/tun"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func socketMarkControl(fwmark int) func(network, address string, c syscall.RawConn) error {
	if fwmark <= 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, fwmark)
		}); err != nil {
			return err
		}
		return sockErr
	}
}
