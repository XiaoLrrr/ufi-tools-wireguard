package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type StatusOutput struct {
	Interface    string       `json:"interface"`
	Running      bool         `json:"running"`
	Mode         string       `json:"mode"` // "kernel", "userspace", "stopped"
	MTU          int          `json:"mtu"`
	Addresses    []string     `json:"addresses"`
	PublicKey    string       `json:"public_key,omitempty"`
	ListenPort   int          `json:"listen_port"`
	FwMark       uint32       `json:"fwmark"`
	TotalRxBytes int64        `json:"total_rx_bytes"`
	TotalTxBytes int64        `json:"total_tx_bytes"`
	Peers        []PeerStatus `json:"peers"`
}

type PeerStatus struct {
	PublicKey         string   `json:"public_key"`
	PresharedKeySet   bool     `json:"preshared_key_set"`
	Endpoint          string   `json:"endpoint,omitempty"`
	AllowedIPs        []string `json:"allowed_ips"`
	LastHandshakeUnix int64    `json:"last_handshake_unix"`
	LastHandshakeAgo  int64    `json:"last_handshake_ago_sec"`
	RxBytes           int64    `json:"rx_bytes"`
	TxBytes           int64    `json:"tx_bytes"`
	KeepaliveSec      int      `json:"keepalive_sec"`
	Connected         bool     `json:"connected"`
}

func uapiSocketExists(uapiPath string) bool {
	if uapiPath == "" {
		return false
	}
	st, err := os.Stat(uapiPath)
	return err == nil && (st.Mode()&os.ModeSocket) != 0
}

func ApplyWireGuardConfig(ctx context.Context, iface string, cfg *Config, uapiPath string, fwmarkOverride uint32, prefer string) error {
	if errs := cfg.Validate(); len(errs) > 0 {
		return fmt.Errorf("config validation failed: %v", errs)
	}

	privKey, err := wgtypes.ParseKey(cfg.Interface.PrivateKey)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}

	fwmark := cfg.Interface.FwMark
	if fwmarkOverride != 0 {
		fwmark = fwmarkOverride
	}
	fwInt := int(fwmark)

	wgCfg := wgtypes.Config{
		PrivateKey:   &privKey,
		FirewallMark: &fwInt,
		ReplacePeers: true,
		Peers:        make([]wgtypes.PeerConfig, 0, len(cfg.Peers)),
	}
	if cfg.Interface.ListenPort > 0 {
		lp := cfg.Interface.ListenPort
		wgCfg.ListenPort = &lp
	}

	for _, p := range cfg.Peers {
		pubKey, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			return fmt.Errorf("parse peer public key: %w", err)
		}
		pc := wgtypes.PeerConfig{
			PublicKey:         pubKey,
			ReplaceAllowedIPs: true,
		}
		if p.PresharedKey != "" {
			psk, err := wgtypes.ParseKey(p.PresharedKey)
			if err != nil {
				return fmt.Errorf("parse preshared key: %w", err)
			}
			pc.PresharedKey = &psk
		}
		if p.Endpoint != "" {
			udpAddr, err := ResolveEndpoint(ctx, p.Endpoint, prefer, fwmark)
			if err != nil {
				return fmt.Errorf("resolve endpoint %q: %w", p.Endpoint, err)
			}
			pc.Endpoint = udpAddr
		}
		if p.PersistentKeepalive > 0 {
			ka := time.Duration(p.PersistentKeepalive) * time.Second
			pc.PersistentKeepaliveInterval = &ka
		}
		for _, cidr := range p.AllowedIPs {
			_, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				return fmt.Errorf("parse allowed ip %q: %w", cidr, err)
			}
			pc.AllowedIPs = append(pc.AllowedIPs, *ipNet)
		}
		wgCfg.Peers = append(wgCfg.Peers, pc)
	}

	if uapiSocketExists(uapiPath) {
		return uapiConfigureDevice(uapiPath, wgCfg)
	}

	client, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl.New: %w", err)
	}
	defer client.Close()
	return client.ConfigureDevice(iface, wgCfg)
}

func SetPeerEndpoint(ctx context.Context, iface string, pubKeyStr string, endpoint string, uapiPath string, fwmark uint32, prefer string) (string, error) {
	pubKey, err := wgtypes.ParseKey(pubKeyStr)
	if err != nil {
		return "", fmt.Errorf("invalid public key: %w", err)
	}
	udpAddr, err := ResolveEndpoint(ctx, endpoint, prefer, fwmark)
	if err != nil {
		return "", err
	}
	wgCfg := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:  pubKey,
				UpdateOnly: true,
				Endpoint:   udpAddr,
			},
		},
	}

	if uapiSocketExists(uapiPath) {
		if err := uapiConfigureDevice(uapiPath, wgCfg); err != nil {
			return "", err
		}
		return udpAddr.String(), nil
	}

	client, err := wgctrl.New()
	if err != nil {
		return "", fmt.Errorf("wgctrl.New: %w", err)
	}
	defer client.Close()
	if err := client.ConfigureDevice(iface, wgCfg); err != nil {
		return "", err
	}
	return udpAddr.String(), nil
}

func GetWireGuardStatus(iface string, uapiPath string) StatusOutput {
	linkInfo := GetLinkState(iface)
	out := StatusOutput{
		Interface: iface,
		Running:   false,
		Mode:      "stopped",
		MTU:       linkInfo.MTU,
		Addresses: linkInfo.Addresses,
		Peers:     []PeerStatus{},
	}

	var dev *wgtypes.Device
	var err error

	if uapiSocketExists(uapiPath) {
		dev, err = uapiGetDevice(uapiPath, iface)
		if err == nil {
			out.Mode = "userspace"
		}
	}
	if dev == nil {
		if client, cerr := wgctrl.New(); cerr == nil {
			dev, err = client.Device(iface)
			_ = client.Close()
			if err == nil && dev != nil {
				if dev.Type == wgtypes.Userspace {
					out.Mode = "userspace"
				} else {
					out.Mode = "kernel"
				}
			}
		}
	}

	if dev == nil {
		return out
	}

	out.Running = linkInfo.Exists && linkInfo.Up
	out.PublicKey = dev.PublicKey.String()
	out.ListenPort = dev.ListenPort
	out.FwMark = uint32(dev.FirewallMark)

	zeroKey := wgtypes.Key{}
	now := time.Now()

	for _, p := range dev.Peers {
		ps := PeerStatus{
			PublicKey:       p.PublicKey.String(),
			PresharedKeySet: p.PresharedKey != zeroKey,
			AllowedIPs:      make([]string, 0, len(p.AllowedIPs)),
			RxBytes:         p.ReceiveBytes,
			TxBytes:         p.TransmitBytes,
			KeepaliveSec:    int(p.PersistentKeepaliveInterval.Seconds()),
		}
		if p.Endpoint != nil {
			ps.Endpoint = p.Endpoint.String()
		}
		for _, ipNet := range p.AllowedIPs {
			ps.AllowedIPs = append(ps.AllowedIPs, ipNet.String())
		}
		if !p.LastHandshakeTime.IsZero() {
			ps.LastHandshakeUnix = p.LastHandshakeTime.Unix()
			ago := int64(now.Sub(p.LastHandshakeTime).Seconds())
			if ago < 0 {
				ago = 0
			}
			ps.LastHandshakeAgo = ago
			ps.Connected = ago < 180
		} else {
			ps.LastHandshakeAgo = -1
		}
		out.TotalRxBytes += p.ReceiveBytes
		out.TotalTxBytes += p.TransmitBytes
		out.Peers = append(out.Peers, ps)
	}

	return out
}
