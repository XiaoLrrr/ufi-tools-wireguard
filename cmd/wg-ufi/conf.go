package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Config struct {
	Interface InterfaceConfig `json:"interface"`
	Peers     []PeerConfig    `json:"peers"`
	Warnings  []string        `json:"warnings,omitempty"`
}

type InterfaceConfig struct {
	PrivateKey string   `json:"-"`
	PublicKey  string   `json:"public_key,omitempty"`
	Addresses  []string `json:"addresses"`
	ListenPort int      `json:"listen_port"`
	MTU        int      `json:"mtu"`
	DNS        []string `json:"dns,omitempty"`
	Table      string   `json:"table,omitempty"`
	FwMark     uint32   `json:"fwmark,omitempty"`
}

type PeerConfig struct {
	PublicKey           string   `json:"public_key"`
	PresharedKey        string   `json:"-"`
	HasPresharedKey     bool     `json:"has_preshared_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	EndpointHost        string   `json:"endpoint_host,omitempty"`
	EndpointPort        int      `json:"endpoint_port,omitempty"`
	EndpointIsDomain    bool     `json:"endpoint_is_domain"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

type ConfSummary struct {
	Valid        bool          `json:"valid"`
	Errors       []string      `json:"errors,omitempty"`
	Warnings     []string      `json:"warnings,omitempty"`
	PublicKey    string        `json:"public_key,omitempty"`
	ListenPort   int           `json:"listen_port"`
	MTU          int           `json:"mtu"`
	FwMark       uint32        `json:"fwmark"`
	AddressesV4  []string      `json:"addresses_v4"`
	AddressesV6  []string      `json:"addresses_v6"`
	DNSV4        []string      `json:"dns_v4"`
	DNSV6        []string      `json:"dns_v6"`
	AllowedV4    []string      `json:"allowed_v4"`
	AllowedV6    []string      `json:"allowed_v6"`
	HasDefaultV4 bool          `json:"has_default_v4"`
	HasDefaultV6 bool          `json:"has_default_v6"`
	Peers        []PeerSummary `json:"peers"`
}

type PeerSummary struct {
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	EndpointHost        string   `json:"endpoint_host,omitempty"`
	EndpointPort        int      `json:"endpoint_port,omitempty"`
	EndpointIsDomain    bool     `json:"endpoint_is_domain"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

func ParseConfigFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(string(raw))
}

func stripInlineComment(line string) string {
	// Strip UTF-8 BOM if present on first line
	line = strings.TrimPrefix(line, "\uFEFF")
	// Remove comments starting with # or ; (WireGuard base64 keys never contain # or ;)
	for i := 0; i < len(line); i++ {
		if line[i] == '#' || line[i] == ';' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func splitCSV(val string) []string {
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseUint32Flexible(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "off") {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func ParseConfig(content string) (*Config, error) {
	cfg := &Config{
		Interface: InterfaceConfig{
			Addresses: []string{},
			DNS:       []string{},
		},
		Peers:    []PeerConfig{},
		Warnings: []string{},
	}

	section := ""
	var curPeer *PeerConfig

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for lineNo, rawLine := range lines {
		line := stripInlineComment(rawLine)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "interface":
				section = "interface"
				curPeer = nil
			case "peer":
				section = "peer"
				cfg.Peers = append(cfg.Peers, PeerConfig{AllowedIPs: []string{}})
				curPeer = &cfg.Peers[len(cfg.Peers)-1]
			default:
				return nil, fmt.Errorf("line %d: unknown section [%s]", lineNo+1, sec)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("line %d: invalid syntax %q (expected Key = Value)", lineNo+1, line)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.Interface.PrivateKey = val
			case "address":
				cfg.Interface.Addresses = append(cfg.Interface.Addresses, splitCSV(val)...)
			case "listenport":
				p, err := strconv.Atoi(val)
				if err != nil || p < 0 || p > 65535 {
					return nil, fmt.Errorf("line %d: invalid ListenPort %q", lineNo+1, val)
				}
				cfg.Interface.ListenPort = p
			case "mtu":
				m, err := strconv.Atoi(val)
				if err != nil || m < 576 || m > 65535 {
					return nil, fmt.Errorf("line %d: invalid MTU %q", lineNo+1, val)
				}
				cfg.Interface.MTU = m
			case "dns":
				cfg.Interface.DNS = append(cfg.Interface.DNS, splitCSV(val)...)
			case "table":
				cfg.Interface.Table = val
			case "fwmark":
				fw, err := parseUint32Flexible(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid FwMark %q", lineNo+1, val)
				}
				cfg.Interface.FwMark = fw
			case "preup", "postup", "predown", "postdown", "saveconfig":
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("ignored wg-quick directive %q at line %d (managed by service.sh)", key, lineNo+1))
			default:
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("ignored unknown [Interface] key %q at line %d", key, lineNo+1))
			}

		case "peer":
			if curPeer == nil {
				return nil, fmt.Errorf("line %d: peer key outside [Peer]", lineNo+1)
			}
			switch key {
			case "publickey":
				curPeer.PublicKey = val
			case "presharedkey":
				curPeer.PresharedKey = val
				curPeer.HasPresharedKey = val != ""
			case "endpoint":
				curPeer.Endpoint = val
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Endpoint %q: %w", lineNo+1, val, err)
				}
				port, err := strconv.Atoi(portStr)
				if err != nil || port <= 0 || port > 65535 {
					return nil, fmt.Errorf("line %d: invalid Endpoint port %q", lineNo+1, portStr)
				}
				curPeer.EndpointHost = host
				curPeer.EndpointPort = port
				curPeer.EndpointIsDomain = net.ParseIP(host) == nil
			case "allowedips":
				curPeer.AllowedIPs = append(curPeer.AllowedIPs, splitCSV(val)...)
			case "persistentkeepalive":
				if strings.EqualFold(val, "off") || val == "" {
					curPeer.PersistentKeepalive = 0
				} else {
					ka, err := strconv.Atoi(val)
					if err != nil || ka < 0 || ka > 65535 {
						return nil, fmt.Errorf("line %d: invalid PersistentKeepalive %q", lineNo+1, val)
					}
					curPeer.PersistentKeepalive = ka
				}
			default:
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("ignored unknown [Peer] key %q at line %d", key, lineNo+1))
			}

		default:
			return nil, fmt.Errorf("line %d: key %q outside [Interface]/[Peer] section", lineNo+1, key)
		}
	}

	if cfg.Interface.PrivateKey != "" {
		if k, err := wgtypes.ParseKey(cfg.Interface.PrivateKey); err == nil {
			cfg.Interface.PublicKey = k.PublicKey().String()
		}
	}

	return cfg, nil
}

func (c *Config) Validate() []string {
	var errs []string
	if c.Interface.PrivateKey == "" {
		errs = append(errs, "[Interface] missing PrivateKey")
	} else if _, err := wgtypes.ParseKey(c.Interface.PrivateKey); err != nil {
		errs = append(errs, fmt.Sprintf("[Interface] invalid PrivateKey: %v", err))
	}

	if len(c.Interface.Addresses) == 0 {
		errs = append(errs, "[Interface] missing Address (e.g. 10.0.0.2/24)")
	}
	for _, a := range c.Interface.Addresses {
		if !strings.Contains(a, "/") {
			ip := net.ParseIP(a)
			if ip == nil {
				errs = append(errs, fmt.Sprintf("[Interface] invalid Address %q", a))
			}
			continue
		}
		if _, _, err := net.ParseCIDR(a); err != nil {
			errs = append(errs, fmt.Sprintf("[Interface] invalid Address CIDR %q: %v", a, err))
		}
	}

	if len(c.Peers) == 0 {
		errs = append(errs, "no [Peer] section configured")
	}
	for idx, p := range c.Peers {
		prefix := fmt.Sprintf("[Peer #%d]", idx+1)
		if p.PublicKey == "" {
			errs = append(errs, prefix+" missing PublicKey")
		} else if _, err := wgtypes.ParseKey(p.PublicKey); err != nil {
			errs = append(errs, fmt.Sprintf("%s invalid PublicKey: %v", prefix, err))
		}
		if p.PresharedKey != "" {
			if _, err := wgtypes.ParseKey(p.PresharedKey); err != nil {
				errs = append(errs, fmt.Sprintf("%s invalid PresharedKey: %v", prefix, err))
			}
		}
		if len(p.AllowedIPs) == 0 {
			errs = append(errs, prefix+" missing AllowedIPs")
		}
		for _, cidr := range p.AllowedIPs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				errs = append(errs, fmt.Sprintf("%s invalid AllowedIPs CIDR %q: %v", prefix, cidr, err))
			}
		}
	}
	return errs
}

func normalizeAddressCIDR(a string) (string, bool, error) {
	if strings.Contains(a, "/") {
		ip, ipNet, err := net.ParseCIDR(a)
		if err != nil {
			return "", false, err
		}
		ones, _ := ipNet.Mask.Size()
		if v4 := ip.To4(); v4 != nil {
			return fmt.Sprintf("%s/%d", v4.String(), ones), true, nil
		}
		return fmt.Sprintf("%s/%d", ip.String(), ones), false, nil
	}
	ip := net.ParseIP(a)
	if ip == nil {
		return "", false, fmt.Errorf("invalid IP %q", a)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32", true, nil
	}
	return ip.String() + "/128", false, nil
}

func (c *Config) Summary() ConfSummary {
	errs := c.Validate()
	s := ConfSummary{
		Valid:       len(errs) == 0,
		Errors:      errs,
		Warnings:    c.Warnings,
		PublicKey:   c.Interface.PublicKey,
		ListenPort:  c.Interface.ListenPort,
		MTU:         c.Interface.MTU,
		FwMark:      c.Interface.FwMark,
		AddressesV4: []string{},
		AddressesV6: []string{},
		DNSV4:       []string{},
		DNSV6:       []string{},
		AllowedV4:   []string{},
		AllowedV6:   []string{},
		Peers:       make([]PeerSummary, 0, len(c.Peers)),
	}

	for _, a := range c.Interface.Addresses {
		norm, isV4, err := normalizeAddressCIDR(a)
		if err != nil {
			continue
		}
		if isV4 {
			s.AddressesV4 = append(s.AddressesV4, norm)
		} else {
			s.AddressesV6 = append(s.AddressesV6, norm)
		}
	}

	for _, d := range c.Interface.DNS {
		ip := net.ParseIP(d)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			s.DNSV4 = append(s.DNSV4, ip.To4().String())
		} else {
			s.DNSV6 = append(s.DNSV6, ip.String())
		}
	}

	seenV4 := map[string]bool{}
	seenV6 := map[string]bool{}

	for _, p := range c.Peers {
		s.Peers = append(s.Peers, PeerSummary{
			PublicKey:           p.PublicKey,
			Endpoint:            p.Endpoint,
			EndpointHost:        p.EndpointHost,
			EndpointPort:        p.EndpointPort,
			EndpointIsDomain:    p.EndpointIsDomain,
			AllowedIPs:          p.AllowedIPs,
			PersistentKeepalive: p.PersistentKeepalive,
		})
		for _, rawCIDR := range p.AllowedIPs {
			ip, ipNet, err := net.ParseCIDR(rawCIDR)
			if err != nil {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			norm := ipNet.String()
			if ip.To4() != nil {
				if ones == 0 {
					s.HasDefaultV4 = true
				}
				if !seenV4[norm] {
					seenV4[norm] = true
					s.AllowedV4 = append(s.AllowedV4, norm)
				}
			} else {
				if ones == 0 {
					s.HasDefaultV6 = true
				}
				if !seenV6[norm] {
					seenV6[norm] = true
					s.AllowedV6 = append(s.AllowedV6, norm)
				}
			}
		}
	}

	return s
}
