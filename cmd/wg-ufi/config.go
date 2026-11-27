package main

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type WGPeerConfig struct {
	PublicKey           string   `json:"public_key"`
	PresharedKey        string   `json:"preshared_key,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	Endpoint            string   `json:"endpoint,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`
	Comment             string   `json:"comment,omitempty"`
}

type WGConfig struct {
	PrivateKey    string         `json:"private_key,omitempty"`
	PublicKey     string         `json:"public_key,omitempty"`
	ListenPort    int            `json:"listen_port,omitempty"`
	FwMark        *uint32        `json:"fwmark,omitempty"`
	FwMarkOff     bool           `json:"fwmark_off,omitempty"`
	MTU           int            `json:"mtu,omitempty"`
	Table         string         `json:"table,omitempty"`
	Addresses     []string       `json:"addresses"`
	AddressesV4   []string       `json:"addresses_v4"`
	AddressesV6   []string       `json:"addresses_v6"`
	DNS           []string       `json:"dns"`
	DNSV4         []string       `json:"dns_v4"`
	DNSV6         []string       `json:"dns_v6"`
	AllowedIPsV4  []string       `json:"allowed_ips_v4"`
	AllowedIPsV6  []string       `json:"allowed_ips_v6"`
	HasDefaultV4  bool           `json:"has_default_v4"`
	HasDefaultV6  bool           `json:"has_default_v6"`
	HasDomainPeer bool           `json:"has_domain_peer"`
	PreUp         []string       `json:"pre_up,omitempty"`
	PostUp        []string       `json:"post_up,omitempty"`
	PreDown       []string       `json:"pre_down,omitempty"`
	PostDown      []string       `json:"post_down,omitempty"`
	Peers         []WGPeerConfig `json:"peers"`
	Warnings      []string       `json:"warnings,omitempty"`
}

func splitCSV(val string) []string {
	var out []string
	for _, part := range strings.Split(val, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func stripInlineComment(line string) string {
	// Only strip comments starting with '#' or ';' when preceded by whitespace or at index 0.
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return ""
	}
	for i := 0; i < len(line); i++ {
		if (line[i] == '#' || line[i] == ';') && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return trimmed
}

func parseWGConfFile(path string) (*WGConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseWGConf(bufio.NewScanner(f))
}

func parseWGConf(scanner *bufio.Scanner) (*WGConfig, error) {
	cfg := &WGConfig{
		Addresses:    []string{},
		AddressesV4:  []string{},
		AddressesV6:  []string{},
		DNS:          []string{},
		DNSV4:        []string{},
		DNSV6:        []string{},
		AllowedIPsV4: []string{},
		AllowedIPsV6: []string{},
		Peers:        []WGPeerConfig{},
	}

	section := ""
	var curPeer *WGPeerConfig
	var lastComment string
	lineNo := 0

	flushPeer := func() error {
		if curPeer == nil {
			return nil
		}
		if curPeer.PublicKey == "" {
			return fmt.Errorf("[Peer] 缺少 PublicKey")
		}
		if _, err := wgtypes.ParseKey(curPeer.PublicKey); err != nil {
			return fmt.Errorf("[Peer] PublicKey 格式无效: %w", err)
		}
		if curPeer.PresharedKey != "" {
			if _, err := wgtypes.ParseKey(curPeer.PresharedKey); err != nil {
				return fmt.Errorf("[Peer] PresharedKey 格式无效: %w", err)
			}
		}
		cfg.Peers = append(cfg.Peers, *curPeer)
		curPeer = nil
		return nil
	}

	seenV4 := map[string]bool{}
	seenV6 := map[string]bool{}

	for scanner.Scan() {
		lineNo++
		raw := strings.TrimSuffix(scanner.Text(), "\r")
		trimRaw := strings.TrimSpace(raw)
		if strings.HasPrefix(trimRaw, "#") || strings.HasPrefix(trimRaw, ";") {
			c := strings.TrimSpace(strings.TrimLeft(trimRaw, "#;"))
			if c != "" {
				lastComment = c
			}
			continue
		}
		line := stripInlineComment(raw)
		if line == "" {
			lastComment = ""
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			secName := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if secName == "interface" {
				if err := flushPeer(); err != nil {
					return nil, err
				}
				section = "interface"
				lastComment = ""
				continue
			}
			if secName == "peer" {
				if err := flushPeer(); err != nil {
					return nil, err
				}
				section = "peer"
				curPeer = &WGPeerConfig{
					AllowedIPs: []string{},
					Comment:    lastComment,
				}
				lastComment = ""
				continue
			}
			return nil, fmt.Errorf("第 %d 行：不支持的区块 %s", lineNo, line)
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("第 %d 行：语法错误（缺少 '='）: %s", lineNo, line)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		lastComment = ""

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				k, err := wgtypes.ParseKey(val)
				if err != nil {
					return nil, fmt.Errorf("第 %d 行：PrivateKey 格式无效: %w", lineNo, err)
				}
				cfg.PrivateKey = k.String()
				cfg.PublicKey = k.PublicKey().String()
			case "address":
				for _, item := range splitCSV(val) {
					pfx, err := parseAddressOrCIDR(item)
					if err != nil {
						return nil, fmt.Errorf("第 %d 行：Address '%s' 无效: %w", lineNo, item, err)
					}
					norm := pfx.String()
					cfg.Addresses = append(cfg.Addresses, norm)
					if pfx.Addr().Is4() {
						cfg.AddressesV4 = append(cfg.AddressesV4, norm)
					} else {
						cfg.AddressesV6 = append(cfg.AddressesV6, norm)
					}
				}
			case "dns":
				for _, item := range splitCSV(val) {
					cfg.DNS = append(cfg.DNS, item)
					if addr, err := netip.ParseAddr(item); err == nil {
						if addr.Is4() {
							cfg.DNSV4 = append(cfg.DNSV4, addr.String())
						} else {
							cfg.DNSV6 = append(cfg.DNSV6, addr.String())
						}
					}
				}
			case "mtu":
				mtu, err := strconv.Atoi(val)
				if err != nil || mtu < 576 || mtu > 65535 {
					return nil, fmt.Errorf("第 %d 行：MTU '%s' 无效", lineNo, val)
				}
				cfg.MTU = mtu
			case "listenport":
				p, err := strconv.Atoi(val)
				if err != nil || p < 0 || p > 65535 {
					return nil, fmt.Errorf("第 %d 行：ListenPort '%s' 无效", lineNo, val)
				}
				cfg.ListenPort = p
			case "fwmark":
				if strings.EqualFold(val, "off") {
					cfg.FwMarkOff = true
				} else {
					m, err := strconv.ParseUint(val, 0, 32)
					if err != nil {
						return nil, fmt.Errorf("第 %d 行：FwMark '%s' 无效", lineNo, val)
					}
					u32 := uint32(m)
					cfg.FwMark = &u32
				}
			case "table":
				cfg.Table = strings.ToLower(val)
			case "preup":
				cfg.PreUp = append(cfg.PreUp, val)
			case "postup":
				cfg.PostUp = append(cfg.PostUp, val)
			case "predown":
				cfg.PreDown = append(cfg.PreDown, val)
			case "postdown":
				cfg.PostDown = append(cfg.PostDown, val)
			case "saveconfig":
				// Ignored gracefully for wg-quick compatibility
			default:
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("第 %d 行：忽略未知 [Interface] 字段 '%s'", lineNo, key))
			}

		case "peer":
			if curPeer == nil {
				return nil, fmt.Errorf("第 %d 行：缺少 [Peer] 区块头", lineNo)
			}
			switch key {
			case "publickey":
				curPeer.PublicKey = val
			case "presharedkey":
				curPeer.PresharedKey = val
			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, fmt.Errorf("第 %d 行：Endpoint '%s' 格式无效（应为 host:port）", lineNo, val)
				}
				p, err := strconv.Atoi(portStr)
				if err != nil || p < 1 || p > 65535 {
					return nil, fmt.Errorf("第 %d 行：Endpoint 端口 '%s' 无效", lineNo, portStr)
				}
				if _, err := netip.ParseAddr(host); err != nil {
					cfg.HasDomainPeer = true
				}
				curPeer.Endpoint = val
			case "allowedips":
				for _, item := range splitCSV(val) {
					pfx, err := parseAddressOrCIDR(item)
					if err != nil {
						return nil, fmt.Errorf("第 %d 行：AllowedIPs '%s' 无效: %w", lineNo, item, err)
					}
					masked := pfx.Masked()
					s := masked.String()
					curPeer.AllowedIPs = append(curPeer.AllowedIPs, s)
					if masked.Addr().Is4() {
						if masked.Bits() == 0 {
							cfg.HasDefaultV4 = true
						}
						if !seenV4[s] {
							seenV4[s] = true
							cfg.AllowedIPsV4 = append(cfg.AllowedIPsV4, s)
						}
					} else {
						if masked.Bits() == 0 {
							cfg.HasDefaultV6 = true
						}
						if !seenV6[s] {
							seenV6[s] = true
							cfg.AllowedIPsV6 = append(cfg.AllowedIPsV6, s)
						}
					}
				}
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") {
					curPeer.PersistentKeepalive = 0
				} else {
					ka, err := strconv.Atoi(val)
					if err != nil || ka < 0 || ka > 65535 {
						return nil, fmt.Errorf("第 %d 行：PersistentKeepalive '%s' 无效", lineNo, val)
					}
					curPeer.PersistentKeepalive = ka
				}
			default:
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("第 %d 行：忽略未知 [Peer] 字段 '%s'", lineNo, key))
			}

		default:
			return nil, fmt.Errorf("第 %d 行：字段未位于 [Interface] 或 [Peer] 区块内", lineNo)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := flushPeer(); err != nil {
		return nil, err
	}
	if cfg.PrivateKey == "" {
		return nil, fmt.Errorf("[Interface] 缺少 PrivateKey")
	}
	return cfg, nil
}

func parseAddressOrCIDR(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
