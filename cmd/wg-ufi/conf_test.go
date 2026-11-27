package main

import (
	"bufio"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestParseOpenWrtClientConfig(t *testing.T) {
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

	raw := "\uFEFF# Exported from OpenWrt LuCI\r\n" +
		"[Interface]\r\n" +
		"PrivateKey = " + priv.String() + " # keep secret\r\n" +
		"Address = 10.66.0.2/24, fd42:42:42::2/64\r\n" +
		"DNS = 192.168.1.1, fd42:42:42::1\r\n" +
		"MTU = 1400\r\n" +
		"PostUp = echo ignored\r\n" +
		"\r\n" +
		"[Peer]\r\n" +
		"PublicKey = " + peerPriv.PublicKey().String() + "\r\n" +
		"PresharedKey = " + psk.String() + "\r\n" +
		"Endpoint = home.ddns.example.com:51820\r\n" +
		"AllowedIPs = 10.66.0.0/24, 192.168.1.0/24\r\n" +
		"AllowedIPs = fd42:42:42::/64\r\n" +
		"PersistentKeepalive = 25\r\n"

	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	s := cfg.Summary()
	if !s.Valid {
		t.Fatalf("expected valid config, got errors: %v", s.Errors)
	}
	if s.PublicKey != priv.PublicKey().String() {
		t.Fatalf("public key mismatch: got %s want %s", s.PublicKey, priv.PublicKey().String())
	}
	if s.MTU != 1400 {
		t.Fatalf("MTU mismatch: got %d", s.MTU)
	}
	if len(s.AddressesV4) != 1 || s.AddressesV4[0] != "10.66.0.2/24" {
		t.Fatalf("unexpected AddressesV4: %v", s.AddressesV4)
	}
	if len(s.AddressesV6) != 1 || s.AddressesV6[0] != "fd42:42:42::2/64" {
		t.Fatalf("unexpected AddressesV6: %v", s.AddressesV6)
	}
	if len(s.DNSV4) != 1 || s.DNSV4[0] != "192.168.1.1" {
		t.Fatalf("unexpected DNSV4: %v", s.DNSV4)
	}
	if s.HasDefaultV4 || s.HasDefaultV6 {
		t.Fatalf("expected non-default routes, got v4=%v v6=%v", s.HasDefaultV4, s.HasDefaultV6)
	}
	if len(s.Peers) != 1 || !s.Peers[0].EndpointIsDomain || s.Peers[0].EndpointPort != 51820 {
		t.Fatalf("unexpected peer summary: %+v", s.Peers)
	}
	if len(s.Warnings) != 1 {
		t.Fatalf("expected 1 warning for PostUp, got %v", s.Warnings)
	}
}

func TestParseIPv6EndpointAndGlobalDefault(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	peer, _ := wgtypes.GeneratePrivateKey()
	raw := `
[Interface]
PrivateKey = ` + priv.String() + `
Address = 10.0.0.2

[Peer]
PublicKey = ` + peer.PublicKey().String() + `
Endpoint = [240e:123:456::1]:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	s := cfg.Summary()
	if !s.Valid {
		t.Fatalf("expected valid config, got errors: %v", s.Errors)
	}
	if !s.HasDefaultV4 || !s.HasDefaultV6 {
		t.Fatalf("expected HasDefaultV4 and HasDefaultV6 to be true")
	}
	if s.AddressesV4[0] != "10.0.0.2/32" {
		t.Fatalf("expected normalized /32 address, got %v", s.AddressesV4)
	}
	if s.Peers[0].EndpointIsDomain {
		t.Fatalf("expected IPv6 literal not to be marked as domain")
	}
	if s.Peers[0].EndpointHost != "240e:123:456::1" {
		t.Fatalf("unexpected IPv6 host: %q", s.Peers[0].EndpointHost)
	}
}

func TestUAPISerializeAndParse(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	peer, _ := wgtypes.GeneratePrivateKey()
	fw := 0xca6c
	ka := 25 * time.Second
	req := buildUAPISetRequest(wgtypes.Config{
		PrivateKey:   &priv,
		FirewallMark: &fw,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:                   peer.PublicKey(),
				ReplaceAllowedIPs:           true,
				PersistentKeepaliveInterval: &ka,
			},
		},
	})
	if !strings.HasPrefix(req, "set=1\n") || !strings.HasSuffix(req, "\n\n") {
		t.Fatalf("invalid UAPI set framing:\n%s", req)
	}
	if !strings.Contains(req, "fwmark=51820\n") || !strings.Contains(req, "persistent_keepalive_interval=25\n") {
		t.Fatalf("missing expected UAPI fields:\n%s", req)
	}

	fakeGet := strings.Join([]string{
		"listen_port=51820",
		"fwmark=51820",
		"public_key=" + "0000000000000000000000000000000000000000000000000000000000000001",
		"endpoint=198.51.100.10:51820",
		"allowed_ip=192.168.1.0/24",
		"last_handshake_time_sec=1700000000",
		"last_handshake_time_nsec=0",
		"rx_bytes=12345",
		"tx_bytes=67890",
		"persistent_keepalive_interval=25",
		"errno=0",
		"",
	}, "\n")
	dev, err := parseUAPIGetResponse(bufio.NewScanner(strings.NewReader(fakeGet)), "wg0")
	if err != nil {
		t.Fatalf("parseUAPIGetResponse failed: %v", err)
	}
	if dev.FirewallMark != 51820 || len(dev.Peers) != 1 || dev.Peers[0].ReceiveBytes != 12345 || dev.Peers[0].TransmitBytes != 67890 {
		t.Fatalf("unexpected parsed device: %+v", dev)
	}
}
