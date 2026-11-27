package main

import (
	"bufio"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestParseWGConfClientAndServer(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerPriv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	confText := strings.Join([]string{
		"# Home WireGuard Tunnel",
		"[Interface]",
		"PrivateKey = " + priv.String(),
		"Address = 10.66.66.2/24, fd42:42:42::2/64",
		"DNS = 223.5.5.5, 2400:3200::1",
		"MTU = 1380",
		"ListenPort = 51820",
		"",
		"# Home Router",
		"[Peer]",
		"PublicKey = " + peerPriv.PublicKey().String(),
		"PresharedKey = " + psk.String(),
		"Endpoint = wg.example.com:51820",
		"AllowedIPs = 10.66.66.0/24, 192.168.10.0/24, 0.0.0.0/0",
		"PersistentKeepalive = 25",
	}, "\r\n")

	cfg, err := parseWGConf(bufio.NewScanner(strings.NewReader(confText)))
	if err != nil {
		t.Fatalf("parseWGConf failed: %v", err)
	}
	if cfg.PublicKey != priv.PublicKey().String() {
		t.Fatalf("pubkey mismatch: got %s want %s", cfg.PublicKey, priv.PublicKey().String())
	}
	if len(cfg.AddressesV4) != 1 || cfg.AddressesV4[0] != "10.66.66.2/24" {
		t.Fatalf("unexpected v4 addresses: %+v", cfg.AddressesV4)
	}
	if len(cfg.AddressesV6) != 1 || cfg.AddressesV6[0] != "fd42:42:42::2/64" {
		t.Fatalf("unexpected v6 addresses: %+v", cfg.AddressesV6)
	}
	if cfg.MTU != 1380 || cfg.ListenPort != 51820 {
		t.Fatalf("unexpected mtu/port: %d / %d", cfg.MTU, cfg.ListenPort)
	}
	if !cfg.HasDefaultV4 || cfg.HasDefaultV6 {
		t.Fatalf("unexpected default flags: v4=%v v6=%v", cfg.HasDefaultV4, cfg.HasDefaultV6)
	}
	if !cfg.HasDomainPeer {
		t.Fatalf("expected HasDomainPeer=true")
	}
	if len(cfg.Peers) != 1 || cfg.Peers[0].Comment != "Home Router" {
		t.Fatalf("unexpected peers: %+v", cfg.Peers)
	}
}
