package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func discoverAndroidDNS() []string {
	seen := map[string]bool{}
	var servers []string
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		if addr, err := netip.ParseAddr(ip); err == nil {
			seen[addr.String()] = true
			servers = append(servers, addr.String())
		}
	}

	// U30 Air runs local dnsmasq on 127.0.0.1:53
	add("127.0.0.1")

	// Try Android getprop for carrier DNS servers
	if out, err := exec.Command("getprop").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "dns") {
				continue
			}
			// Format: [net.dns1]: [223.5.5.5]
			parts := strings.SplitN(line, "]: [", 2)
			if len(parts) != 2 {
				continue
			}
			val := strings.TrimSuffix(strings.TrimSpace(parts[1]), "]")
			if val != "" && val != "0.0.0.0" && val != "::" {
				add(val)
			}
		}
	}

	// Reliable public fallbacks in case /etc/resolv.conf is missing on Android
	add("223.5.5.5")
	add("119.29.29.29")
	add("1.1.1.1")
	add("8.8.8.8")
	return servers
}

func resolveEndpoint(endpoint string, timeout time.Duration) (*net.UDPAddr, error) {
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
		return &net.UDPAddr{
			IP:   addr.AsSlice(),
			Port: port,
		}, nil
	}

	// Try system resolver first
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host); err == nil && len(ips) > 0 {
		return &net.UDPAddr{IP: pickPreferredIP(ips), Port: port}, nil
	}

	// Fallback: query Android local dnsmasq / getprop DNS / public DNS directly (handles missing /etc/resolv.conf)
	var lastErr error
	for _, dnsIP := range discoverAndroidDNS() {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2500 * time.Millisecond}
				return d.DialContext(ctx, "udp", net.JoinHostPort(dnsIP, "53"))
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
