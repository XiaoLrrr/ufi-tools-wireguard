//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
)

type ProbeResult struct {
	KernelModule    bool   `json:"kernel_module"`
	ModuleVersion   string `json:"module_version,omitempty"`
	NetlinkCreateOK bool   `json:"netlink_create_ok"`
	NetlinkError    string `json:"netlink_error,omitempty"`
	TunAvailable    bool   `json:"tun_available"`
	TunPath         string `json:"tun_path,omitempty"`
	RecommendedMode string `json:"recommended_mode"`
}

type LinkInfo struct {
	Exists    bool     `json:"exists"`
	Up        bool     `json:"up"`
	Type      string   `json:"type,omitempty"`
	MTU       int      `json:"mtu"`
	Addresses []string `json:"addresses"`
}

func ProbeKernelWireGuard() ProbeResult {
	res := ProbeResult{
		RecommendedMode: "none",
	}

	if st, err := os.Stat("/sys/module/wireguard"); err == nil && st.IsDir() {
		res.KernelModule = true
		if b, err := os.ReadFile("/sys/module/wireguard/version"); err == nil {
			res.ModuleVersion = strings.TrimSpace(string(b))
		}
	}

	for _, p := range []string{"/dev/net/tun", "/dev/tun"} {
		if _, err := os.Stat(p); err == nil {
			res.TunAvailable = true
			res.TunPath = p
			break
		}
	}

	const probeIface = "wg_ufi_prb"
	if existing, err := netlink.LinkByName(probeIface); err == nil {
		_ = netlink.LinkDel(existing)
	}
	probeLink := &netlink.GenericLink{
		LinkAttrs: netlink.LinkAttrs{Name: probeIface},
		LinkType:  "wireguard",
	}
	if err := netlink.LinkAdd(probeLink); err == nil {
		res.NetlinkCreateOK = true
		if created, err2 := netlink.LinkByName(probeIface); err2 == nil {
			_ = netlink.LinkDel(created)
		}
	} else {
		res.NetlinkError = err.Error()
	}

	if res.NetlinkCreateOK || res.KernelModule {
		res.RecommendedMode = "kernel"
	} else if res.TunAvailable {
		res.RecommendedMode = "userspace"
	}
	return res
}

func EnsureKernelLink(iface string, mtu int) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		wgLink := &netlink.GenericLink{
			LinkAttrs: netlink.LinkAttrs{
				Name: iface,
				MTU:  mtu,
			},
			LinkType: "wireguard",
		}
		if err := netlink.LinkAdd(wgLink); err != nil {
			return fmt.Errorf("netlink LinkAdd(%s, type=wireguard): %w", iface, err)
		}
		return nil
	}
	if link.Type() != "wireguard" {
		if err := netlink.LinkDel(link); err != nil {
			return fmt.Errorf("existing link %s has type %s and could not be deleted: %w", iface, link.Type(), err)
		}
		wgLink := &netlink.GenericLink{
			LinkAttrs: netlink.LinkAttrs{
				Name: iface,
				MTU:  mtu,
			},
			LinkType: "wireguard",
		}
		if err := netlink.LinkAdd(wgLink); err != nil {
			return fmt.Errorf("netlink recreate LinkAdd(%s): %w", iface, err)
		}
	}
	return nil
}

func DeleteLink(iface string) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		var lnf netlink.LinkNotFoundError
		if errors.As(err, &lnf) {
			return nil
		}
		return nil
	}
	return netlink.LinkDel(link)
}

func SetLinkAddressesAndUp(iface string, cidrs []string, mtu int) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("link %s not found: %w", iface, err)
	}

	// Remove stale global addresses before applying new ones
	if existing, err := netlink.AddrList(link, netlink.FAMILY_ALL); err == nil {
		for _, a := range existing {
			if a.IP != nil && a.IP.IsLinkLocalUnicast() {
				continue
			}
			_ = netlink.AddrDel(link, &a)
		}
	}

	for _, raw := range cidrs {
		norm, _, err := normalizeAddressCIDR(raw)
		if err != nil {
			return fmt.Errorf("invalid address %q: %w", raw, err)
		}
		nlAddr, err := netlink.ParseAddr(norm)
		if err != nil {
			return fmt.Errorf("parse netlink addr %q: %w", norm, err)
		}
		if err := netlink.AddrReplace(link, nlAddr); err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("AddrReplace(%s, %s): %w", iface, norm, err)
		}
	}

	if mtu > 0 {
		if err := netlink.LinkSetMTU(link, mtu); err != nil {
			return fmt.Errorf("LinkSetMTU(%s, %d): %w", iface, mtu, err)
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("LinkSetUp(%s): %w", iface, err)
	}
	return nil
}

func GetLinkState(iface string) LinkInfo {
	info := LinkInfo{Addresses: []string{}}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return info
	}
	attrs := link.Attrs()
	info.Exists = true
	info.Up = (attrs.Flags & net.FlagUp) != 0
	info.Type = link.Type()
	info.MTU = attrs.MTU

	if addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL); err == nil {
		for _, a := range addrs {
			if a.IPNet != nil && !a.IP.IsLinkLocalUnicast() {
				info.Addresses = append(info.Addresses, a.IPNet.String())
			}
		}
	}
	return info
}
