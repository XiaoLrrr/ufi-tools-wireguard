package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func discoverAndroidDNS() []netip.Addr {
	seen := map[netip.Addr]bool{}
	var servers []netip.Addr
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			return
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.IsUnspecified() || addr.IsLoopback() {
			return
		}
		addr = addr.Unmap()
		if !seen[addr] {
			seen[addr] = true
			servers = append(servers, addr)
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

	// 2. Try Android getprop for carrier IPv4/IPv6 DNS servers (e.g. vendor.net.sipa_eth0.dns1)
	if out, err := exec.Command("getprop").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(strings.ToLower(line), "dns") {
				continue
			}
			parts := strings.SplitN(line, "]: [", 2)
			if len(parts) != 2 {
				continue
			}
			val := strings.TrimSuffix(strings.TrimSpace(parts[1]), "]")
			add(val)
		}
	}

	// 3. Reliable mainland China + global public DNS fallbacks (IPv4 + IPv6)
	add("223.5.5.5")
	add("119.29.29.29")
	add("2400:3200::1")
	add("2402:4e00::")
	add("1.1.1.1")
	add("8.8.8.8")
	return servers
}

func resolveEndpoint(endpoint string, timeout time.Duration, fwmark int) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return nil, fmt.Errorf("Endpoint '%s' 格式无效: %w", endpoint, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("Endpoint 端口 '%s' 无效", portStr)
	}

	// Fast path: literal IPv4 or IPv6 address
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return &net.UDPAddr{
			IP:   addr.AsSlice(),
			Port: port,
		}, nil
	}

	// Only use unmarked DefaultResolver when /etc/resolv.conf exists and no fwmark bypass is needed
	if fwmark <= 0 {
		if _, err := os.Stat("/etc/resolv.conf"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip", host)
			cancel()
			if lerr == nil && len(ips) > 0 {
				return &net.UDPAddr{IP: pickPreferredIP(ips), Port: port}, nil
			}
		}
	}

	// Query carrier / public DNS directly with SO_MARK so DDNS works even under 0.0.0.0/0 global tunnel
	var lastErr error
	for _, dnsAddr := range discoverAndroidDNS() {
		target := net.JoinHostPort(dnsAddr.String(), "53")
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{
					Timeout: 2500 * time.Millisecond,
					Control: socketMarkControl(fwmark),
				}
				return d.DialContext(ctx, "udp", target)
			},
		}
		qctx, qcancel := context.WithTimeout(context.Background(), 3*time.Second)
		ips, err := r.LookupIP(qctx, "ip", host)
		qcancel()
		if err == nil && len(ips) > 0 {
			return &net.UDPAddr{IP: pickPreferredIP(ips), Port: port}, nil
		}
		lastErr = err
	}

	// Final fallback: local 127.0.0.1:53 unmarked
	rLocal := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 1500 * time.Millisecond}
			return d.DialContext(ctx, "udp", "127.0.0.1:53")
		},
	}
	lctx, lcancel := context.WithTimeout(context.Background(), 2*time.Second)
	if ips, err := rLocal.LookupIP(lctx, "ip", host); err == nil && len(ips) > 0 {
		lcancel()
		return &net.UDPAddr{IP: pickPreferredIP(ips), Port: port}, nil
	}
	lcancel()

	if lastErr == nil {
		lastErr = fmt.Errorf("无法解析域名 %s", host)
	}
	return nil, fmt.Errorf("解析 Endpoint '%s' 失败: %w", endpoint, lastErr)
}

func pickPreferredIP(ips []net.IP) net.IP {
	// Prefer IPv4 when both A and AAAA exist unless only IPv6 is returned
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return ips[0]
}
