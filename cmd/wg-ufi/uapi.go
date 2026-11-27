package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// uapiGetDevice queries a WireGuard userspace daemon over an arbitrary Unix socket path.
func uapiGetDevice(sockPath string, iface string) (*wgtypes.Device, error) {
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte("get=1\n\n")); err != nil {
		return nil, err
	}
	return parseUAPIGetResponse(bufio.NewScanner(conn), iface)
}

func parseUAPIGetResponse(sc *bufio.Scanner, iface string) (*wgtypes.Device, error) {
	dev := &wgtypes.Device{
		Name:  iface,
		Type:  wgtypes.Userspace,
		Peers: []wgtypes.Peer{},
	}
	var cur *wgtypes.Peer
	var hsSec int64
	var hsNsec int64

	flushHandshake := func() {
		if cur != nil && (hsSec > 0 || hsNsec > 0) {
			cur.LastHandshakeTime = time.Unix(hsSec, hsNsec)
		}
		hsSec, hsNsec = 0, 0
	}

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			break
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := line[:eq]
		v := line[eq+1:]

		switch k {
		case "errno":
			if v != "0" {
				return nil, fmt.Errorf("uapi get returned errno=%s", v)
			}
		case "private_key":
			if b, err := hex.DecodeString(v); err == nil && len(b) == wgtypes.KeyLen {
				var key wgtypes.Key
				copy(key[:], b)
				dev.PrivateKey = key
				dev.PublicKey = key.PublicKey()
			}
		case "listen_port":
			dev.ListenPort, _ = strconv.Atoi(v)
		case "fwmark":
			dev.FirewallMark, _ = strconv.Atoi(v)
		case "public_key":
			flushHandshake()
			var key wgtypes.Key
			if b, err := hex.DecodeString(v); err == nil && len(b) == wgtypes.KeyLen {
				copy(key[:], b)
			}
			dev.Peers = append(dev.Peers, wgtypes.Peer{PublicKey: key})
			cur = &dev.Peers[len(dev.Peers)-1]
		case "preshared_key":
			if cur != nil {
				if b, err := hex.DecodeString(v); err == nil && len(b) == wgtypes.KeyLen {
					copy(cur.PresharedKey[:], b)
				}
			}
		case "endpoint":
			if cur != nil {
				if ua, err := net.ResolveUDPAddr("udp", v); err == nil {
					cur.Endpoint = ua
				}
			}
		case "allowed_ip":
			if cur != nil {
				if _, ipNet, err := net.ParseCIDR(v); err == nil {
					cur.AllowedIPs = append(cur.AllowedIPs, *ipNet)
				}
			}
		case "last_handshake_time_sec":
			hsSec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			hsNsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			if cur != nil {
				cur.ReceiveBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TransmitBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "persistent_keepalive_interval":
			if cur != nil {
				sec, _ := strconv.Atoi(v)
				cur.PersistentKeepaliveInterval = time.Duration(sec) * time.Second
			}
		}
	}
	flushHandshake()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return dev, nil
}

func buildUAPISetRequest(cfg wgtypes.Config) string {
	var b strings.Builder
	b.WriteString("set=1\n")
	if cfg.PrivateKey != nil {
		fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(cfg.PrivateKey[:]))
	}
	if cfg.ListenPort != nil {
		fmt.Fprintf(&b, "listen_port=%d\n", *cfg.ListenPort)
	}
	if cfg.FirewallMark != nil {
		fmt.Fprintf(&b, "fwmark=%d\n", *cfg.FirewallMark)
	}
	if cfg.ReplacePeers {
		b.WriteString("replace_peers=true\n")
	}
	for _, p := range cfg.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(p.PublicKey[:]))
		if p.Remove {
			b.WriteString("remove=true\n")
			continue
		}
		if p.UpdateOnly {
			b.WriteString("update_only=true\n")
		}
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(p.PresharedKey[:]))
		}
		if p.Endpoint != nil {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint.String())
		}
		if p.PersistentKeepaliveInterval != nil {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", int(p.PersistentKeepaliveInterval.Seconds()))
		}
		if p.ReplaceAllowedIPs {
			b.WriteString("replace_allowed_ips=true\n")
		}
		for _, ipNet := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ipNet.String())
		}
	}
	b.WriteString("\n")
	return b.String()
}

// uapiConfigureDevice configures a userspace WireGuard daemon over an arbitrary Unix socket path.
func uapiConfigureDevice(sockPath string, cfg wgtypes.Config) error {
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	req := buildUAPISetRequest(cfg)
	if _, err := conn.Write([]byte(req)); err != nil {
		return err
	}

	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "errno=") {
			code := strings.TrimPrefix(line, "errno=")
			if code != "0" {
				return fmt.Errorf("uapi set returned errno=%s", code)
			}
			return nil
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return nil
}
