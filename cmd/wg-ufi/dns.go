package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// DiscoverDNSServers finds DNS servers without relying solely on /etc/resolv.conf,
// which is absent on stock Android devices (such as ZTE U30 Air).
func DiscoverDNSServers() []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(ipStr string) {
		ipStr = strings.TrimSpace(ipStr)
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			return
		}
		var hp string
		if ip.To4() != nil {
			hp = ip.To4().String() + ":53"
		} else {
			hp = "[" + ip.String() + "]:53"
		}
		if !seen[hp] {
			seen[hp] = true
			out = append(out, hp)
		}
	}

	// 1. Read /etc/resolv.conf if present
	if f, err := os.Open("/etc/resolv.conf"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 && fields[0] == "nameserver" {
				add(fields[1])
			}
		}
		_ = f.Close()
	}

	// 2. Android getprop DNS properties
	if raw, err := exec.Command("getprop").Output(); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			line := sc.Text()
			if !strings.Contains(line, "dns") {
				continue
			}
			// Format: [net.dns1]: [114.114.114.114]
			parts := strings.Split(line, "]: [")
			if len(parts) != 2 {
				continue
			}
			val := strings.TrimSuffix(strings.TrimSpace(parts[1]), "]")
			add(val)
		}
	}

	// 3. Reliable mainland China + global public DNS fallbacks (IPv4 + IPv6)
	fallbacks := []string{
		"223.5.5.5",
		"119.29.29.29",
		"2400:3200::1",
		"2402:4e00::",
		"1.1.1.1",
	}
	for _, fb := range fallbacks {
		add(fb)
	}
	return out
}

func makeMarkedResolver(serverAddr string, fwmark uint32) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 3 * time.Second,
				Control: socketMarkControl(fwmark),
			}
			return d.DialContext(ctx, network, serverAddr)
		},
	}
}

// ResolveEndpoint resolves "host:port" (including IPv4, IPv6 literal, or DDNS domain)
// using Android-compatible DNS discovery and optional SO_MARK bypass.
func ResolveEndpoint(ctx context.Context, endpoint string, prefer string, fwmark uint32) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid endpoint port %q", portStr)
	}

	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}

	prefer = strings.ToLower(strings.TrimSpace(prefer))
	if prefer == "" {
		prefer = "auto"
	}

	servers := DiscoverDNSServers()
	var v4IPs []net.IP
	var v6IPs []net.IP
	var lastErr error

	for _, srv := range servers {
		r := makeMarkedResolver(srv, fwmark)
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := r.LookupIPAddr(qctx, host)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		for _, a := range addrs {
			if a.IP == nil {
				continue
			}
			if v4 := a.IP.To4(); v4 != nil {
				v4IPs = append(v4IPs, v4)
			} else {
				v6IPs = append(v6IPs, a.IP)
			}
		}
		if len(v4IPs) > 0 || len(v6IPs) > 0 {
			break
		}
	}

	if len(v4IPs) == 0 && len(v6IPs) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("failed to resolve %q: %w", host, lastErr)
		}
		return nil, fmt.Errorf("failed to resolve %q: no A/AAAA records found", host)
	}

	switch prefer {
	case "v6", "ipv6":
		if len(v6IPs) > 0 {
			return &net.UDPAddr{IP: v6IPs[0], Port: port}, nil
		}
		return &net.UDPAddr{IP: v4IPs[0], Port: port}, nil
	case "v4", "ipv4":
		if len(v4IPs) > 0 {
			return &net.UDPAddr{IP: v4IPs[0], Port: port}, nil
		}
		return &net.UDPAddr{IP: v6IPs[0], Port: port}, nil
	default: // auto: use IPv4 if available, otherwise IPv6 (e.g. AAAA-only home OpenWrt DDNS)
		if len(v4IPs) > 0 {
			return &net.UDPAddr{IP: v4IPs[0], Port: port}, nil
		}
		return &net.UDPAddr{IP: v6IPs[0], Port: port}, nil
	}
}
