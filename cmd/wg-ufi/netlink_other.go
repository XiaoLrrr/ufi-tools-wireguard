//go:build !linux

package main

import "fmt"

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
	return ProbeResult{
		NetlinkError:    "netlink probe is only supported on Linux",
		RecommendedMode: "none",
	}
}

func EnsureKernelLink(_ string, _ int) error {
	return fmt.Errorf("netlink is only supported on Linux")
}

func DeleteLink(_ string) error {
	return fmt.Errorf("netlink is only supported on Linux")
}

func SetLinkAddressesAndUp(_ string, _ []string, _ int) error {
	return fmt.Errorf("netlink is only supported on Linux")
}

func GetLinkState(_ string) LinkInfo {
	return LinkInfo{Addresses: []string{}}
}
