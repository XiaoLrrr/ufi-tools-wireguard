package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type PeerStatus struct {
	PublicKey         string   `json:"public_key"`
	HasPresharedKey   bool     `json:"has_preshared_key"`
	Endpoint          string   `json:"endpoint"`
	AllowedIPs        []string `json:"allowed_ips"`
	LastHandshakeUnix int64    `json:"last_handshake_unix"`
	LastHandshakeAgoS int64    `json:"last_handshake_ago_s"`
	RxBytes           int64    `json:"rx_bytes"`
	TxBytes           int64    `json:"tx_bytes"`
	KeepaliveS        int      `json:"keepalive_s"`
	Online            bool     `json:"online"`
}

type InterfaceStatus struct {
	Running      bool         `json:"running"`
	Mode         string       `json:"mode"`
	Iface        string       `json:"iface"`
	PublicKey    string       `json:"public_key,omitempty"`
	ListenPort   int          `json:"listen_port"`
	FwMark       int          `json:"fwmark"`
	MTU          int          `json:"mtu"`
	Addresses    []string     `json:"addresses"`
	TotalRxBytes int64        `json:"total_rx_bytes"`
	TotalTxBytes int64        `json:"total_tx_bytes"`
	OnlinePeers  int          `json:"online_peers"`
	TotalPeers   int          `json:"total_peers"`
	Peers        []PeerStatus `json:"peers"`
	Error        string       `json:"error,omitempty"`
}

func effectiveFwMark(cfg *WGConfig, defaultFwMark int) int {
	if cfg.FwMarkOff {
		return 0
	}
	if cfg.FwMark != nil {
		return int(*cfg.FwMark)
	}
	return defaultFwMark
}

func buildPeerConfigs(cfg *WGConfig, dnsTimeout time.Duration, fwmark int) ([]wgtypes.PeerConfig, error) {
	var peers []wgtypes.PeerConfig
	for _, p := range cfg.Peers {
		pub, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			return nil, err
		}
		pc := wgtypes.PeerConfig{
			PublicKey:         pub,
			ReplaceAllowedIPs: true,
		}
		if p.PresharedKey != "" {
			psk, err := wgtypes.ParseKey(p.PresharedKey)
			if err != nil {
				return nil, err
			}
			pc.PresharedKey = &psk
		}
		if p.Endpoint != "" {
			udpAddr, err := resolveEndpoint(p.Endpoint, dnsTimeout, fwmark)
			if err != nil {
				return nil, err
			}
			pc.Endpoint = udpAddr
		}
		for _, cidr := range p.AllowedIPs {
			_, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				return nil, err
			}
			pc.AllowedIPs = append(pc.AllowedIPs, *ipNet)
		}
		if p.PersistentKeepalive > 0 {
			dur := time.Duration(p.PersistentKeepalive) * time.Second
			pc.PersistentKeepaliveInterval = &dur
		}
		peers = append(peers, pc)
	}
	return peers, nil
}

func applyKernelConfig(iface string, cfg *WGConfig, defaultFwMark int) error {
	c, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("打开 WireGuard Netlink 客户端失败: %w", err)
	}
	defer c.Close()

	priv, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return err
	}
	fm := effectiveFwMark(cfg, defaultFwMark)
	peers, err := buildPeerConfigs(cfg, 6*time.Second, fm)
	if err != nil {
		return err
	}

	wc := wgtypes.Config{
		PrivateKey:   &priv,
		ReplacePeers: true,
		Peers:        peers,
	}
	if cfg.ListenPort > 0 {
		lp := cfg.ListenPort
		wc.ListenPort = &lp
	}
	if !cfg.FwMarkOff {
		wc.FirewallMark = &fm
	}
	return c.ConfigureDevice(iface, wc)
}

func formatUAPISet(cfg *WGConfig, peers []wgtypes.PeerConfig, defaultFwMark int) (string, error) {
	priv, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("set=1\n")
	b.WriteString("private_key=" + hex.EncodeToString(priv[:]) + "\n")
	if cfg.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	}
	if cfg.FwMarkOff {
		b.WriteString("fwmark=0\n")
	} else {
		fm := defaultFwMark
		if cfg.FwMark != nil {
			fm = int(*cfg.FwMark)
		}
		fmt.Fprintf(&b, "fwmark=%d\n", fm)
	}
	b.WriteString("replace_peers=true\n")

	for _, p := range peers {
		b.WriteString("public_key=" + hex.EncodeToString(p.PublicKey[:]) + "\n")
		if p.PresharedKey != nil {
			b.WriteString("preshared_key=" + hex.EncodeToString(p.PresharedKey[:]) + "\n")
		}
		if p.Endpoint != nil {
			b.WriteString("endpoint=" + p.Endpoint.String() + "\n")
		}
		if p.PersistentKeepaliveInterval != nil {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", int(p.PersistentKeepaliveInterval.Seconds()))
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, ipNet := range p.AllowedIPs {
			b.WriteString("allowed_ip=" + ipNet.String() + "\n")
		}
	}
	b.WriteString("\n")
	return b.String(), nil
}

func sendUAPI(sockPath, payload string) (string, error) {
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return "", fmt.Errorf("连接 UAPI Socket (%s) 失败: %w", sockPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte(payload)); err != nil {
		return "", err
	}
	var out strings.Builder
	sc := bufio.NewScanner(conn)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	resp := out.String()
	for _, line := range strings.Split(resp, "\n") {
		if strings.HasPrefix(line, "errno=") {
			code := strings.TrimPrefix(line, "errno=")
			if code != "0" {
				return resp, fmt.Errorf("UAPI 返回错误 errno=%s", code)
			}
		}
	}
	return resp, nil
}

func applyUAPIConfig(sockPath string, cfg *WGConfig, defaultFwMark int) error {
	fm := effectiveFwMark(cfg, defaultFwMark)
	peers, err := buildPeerConfigs(cfg, 6*time.Second, fm)
	if err != nil {
		return err
	}
	payload, err := formatUAPISet(cfg, peers, defaultFwMark)
	if err != nil {
		return err
	}
	_, err = sendUAPI(sockPath, payload)
	return err
}

func hexToWGKeyBase64(h string) string {
	b, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil || len(b) != wgtypes.KeyLen {
		return h
	}
	k, err := wgtypes.NewKey(b)
	if err != nil {
		return h
	}
	return k.String()
}

func fillInterfaceNetInfo(st *InterfaceStatus) {
	ifi, err := net.InterfaceByName(st.Iface)
	if err != nil {
		return
	}
	st.MTU = ifi.MTU
	if addrs, err := ifi.Addrs(); err == nil {
		for _, a := range addrs {
			st.Addresses = append(st.Addresses, a.String())
		}
	}
}

func queryKernelStatus(iface string) (*InterfaceStatus, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer c.Close()

	dev, err := c.Device(iface)
	if err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	st := &InterfaceStatus{
		Running:    true,
		Mode:       "kernel",
		Iface:      iface,
		PublicKey:  dev.PublicKey.String(),
		ListenPort: dev.ListenPort,
		FwMark:     dev.FirewallMark,
		Addresses:  []string{},
		Peers:      []PeerStatus{},
	}
	fillInterfaceNetInfo(st)

	var zeroKey wgtypes.Key
	for _, p := range dev.Peers {
		ps := PeerStatus{
			PublicKey:       p.PublicKey.String(),
			HasPresharedKey: p.PresharedKey != zeroKey,
			AllowedIPs:      []string{},
			RxBytes:         p.ReceiveBytes,
			TxBytes:         p.TransmitBytes,
			KeepaliveS:      int(p.PersistentKeepaliveInterval.Seconds()),
		}
		if p.Endpoint != nil {
			ps.Endpoint = p.Endpoint.String()
		}
		for _, ipNet := range p.AllowedIPs {
			ps.AllowedIPs = append(ps.AllowedIPs, ipNet.String())
		}
		if !p.LastHandshakeTime.IsZero() && p.LastHandshakeTime.Unix() > 0 {
			ps.LastHandshakeUnix = p.LastHandshakeTime.Unix()
			ago := now - ps.LastHandshakeUnix
			if ago < 0 {
				ago = 0
			}
			ps.LastHandshakeAgoS = ago
			ps.Online = ago <= 180
		}
		st.TotalRxBytes += ps.RxBytes
		st.TotalTxBytes += ps.TxBytes
		if ps.Online {
			st.OnlinePeers++
		}
		st.Peers = append(st.Peers, ps)
	}
	st.TotalPeers = len(st.Peers)
	return st, nil
}

func queryUAPIStatus(iface, sockPath string) (*InterfaceStatus, error) {
	raw, err := sendUAPI(sockPath, "get=1\n\n")
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	st := &InterfaceStatus{
		Running:   true,
		Mode:      "userspace",
		Iface:     iface,
		Addresses: []string{},
		Peers:     []PeerStatus{},
	}
	fillInterfaceNetInfo(st)

	var cur *PeerStatus
	flush := func() {
		if cur == nil {
			return
		}
		if cur.LastHandshakeUnix > 0 {
			ago := now - cur.LastHandshakeUnix
			if ago < 0 {
				ago = 0
			}
			cur.LastHandshakeAgoS = ago
			cur.Online = ago <= 180
		}
		st.TotalRxBytes += cur.RxBytes
		st.TotalTxBytes += cur.TxBytes
		if cur.Online {
			st.OnlinePeers++
		}
		st.Peers = append(st.Peers, *cur)
		cur = nil
	}

	zeroHex := strings.Repeat("00", wgtypes.KeyLen)
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k, v := kv[0], kv[1]
		switch k {
		case "private_key":
			b, err := hex.DecodeString(v)
			if err == nil && len(b) == wgtypes.KeyLen {
				if key, err := wgtypes.NewKey(b); err == nil {
					st.PublicKey = key.PublicKey().String()
				}
			}
		case "listen_port":
			st.ListenPort, _ = strconv.Atoi(v)
		case "fwmark":
			st.FwMark, _ = strconv.Atoi(v)
		case "public_key":
			flush()
			cur = &PeerStatus{
				PublicKey:  hexToWGKeyBase64(v),
				AllowedIPs: []string{},
			}
		case "preshared_key":
			if cur != nil && v != zeroHex {
				cur.HasPresharedKey = true
			}
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "allowed_ip":
			if cur != nil {
				cur.AllowedIPs = append(cur.AllowedIPs, v)
			}
		case "last_handshake_time_sec":
			if cur != nil {
				cur.LastHandshakeUnix, _ = strconv.ParseInt(v, 10, 64)
			}
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "persistent_keepalive_interval":
			if cur != nil {
				cur.KeepaliveS, _ = strconv.Atoi(v)
			}
		}
	}
	flush()
	st.TotalPeers = len(st.Peers)
	return st, nil
}

func refreshPeerKernel(iface string, pubKey string, endpoint *net.UDPAddr, keepaliveSec int, rebindPort bool) error {
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer c.Close()
	pub, err := wgtypes.ParseKey(pubKey)
	if err != nil {
		return err
	}
	pc := wgtypes.PeerConfig{
		PublicKey:  pub,
		UpdateOnly: true,
		Endpoint:   endpoint,
	}
	if keepaliveSec > 0 {
		dur := time.Duration(keepaliveSec) * time.Second
		pc.PersistentKeepaliveInterval = &dur
	}
	wc := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{pc},
	}
	if rebindPort {
		zero := 0
		wc.ListenPort = &zero
	}
	return c.ConfigureDevice(iface, wc)
}

func refreshPeerUAPI(sockPath, pubKey string, endpoint *net.UDPAddr, keepaliveSec int, rebindPort bool) error {
	pub, err := wgtypes.ParseKey(pubKey)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("set=1\n")
	if rebindPort {
		b.WriteString("listen_port=0\n")
	}
	b.WriteString("public_key=" + hex.EncodeToString(pub[:]) + "\n")
	b.WriteString("update_only=true\n")
	b.WriteString("endpoint=" + endpoint.String() + "\n")
	if keepaliveSec > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", keepaliveSec)
	}
	b.WriteString("\n")
	_, err = sendUAPI(sockPath, b.String())
	return err
}
