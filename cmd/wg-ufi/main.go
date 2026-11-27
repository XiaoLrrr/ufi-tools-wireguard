package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const version = "1.0.0"

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "version", "-v", "--version":
		fmt.Println("wg-ufi " + version)

	case "probe":
		writeJSON(ProbeKernelWireGuard())

	case "genkey":
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			fatal("generate private key: %v", err)
		}
		fmt.Println(k.String())

	case "genpsk":
		k, err := wgtypes.GenerateKey()
		if err != nil {
			fatal("generate preshared key: %v", err)
		}
		fmt.Println(k.String())

	case "pubkey":
		var privStr string
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			privStr = strings.TrimSpace(args[0])
		} else {
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				fatal("read stdin: %v", err)
			}
			privStr = strings.TrimSpace(string(b))
		}
		k, err := wgtypes.ParseKey(privStr)
		if err != nil {
			fatal("invalid private key: %v", err)
		}
		fmt.Println(k.PublicKey().String())

	case "genkeypair":
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			fatal("generate private key: %v", err)
		}
		psk, err := wgtypes.GenerateKey()
		if err != nil {
			fatal("generate preshared key: %v", err)
		}
		writeJSON(map[string]string{
			"private_key":   priv.String(),
			"public_key":    priv.PublicKey().String(),
			"preshared_key": psk.String(),
		})

	case "parse-conf":
		fs := flag.NewFlagSet("parse-conf", flag.ExitOnError)
		confPath := fs.String("conf", "", "path to wg0.conf")
		format := fs.String("format", "json", "output format: json|env")
		_ = fs.Parse(args)
		if *confPath == "" {
			fatal("--conf is required")
		}
		cfg, err := ParseConfigFile(*confPath)
		if err != nil {
			if *format == "env" {
				fmt.Println("WG_CONF_VALID=0")
				fmt.Printf("WG_CONF_ERROR=%q\n", err.Error())
			} else {
				writeJSON(ConfSummary{Valid: false, Errors: []string{err.Error()}})
			}
			os.Exit(1)
		}
		summary := cfg.Summary()
		if *format == "env" {
			validInt := 0
			if summary.Valid {
				validInt = 1
			}
			defV4 := 0
			if summary.HasDefaultV4 {
				defV4 = 1
			}
			defV6 := 0
			if summary.HasDefaultV6 {
				defV6 = 1
			}
			var domainPeers []string
			for _, p := range summary.Peers {
				if p.EndpointIsDomain && p.Endpoint != "" {
					domainPeers = append(domainPeers, p.PublicKey+"|"+p.Endpoint)
				}
			}
			fmt.Printf("WG_CONF_VALID=%d\n", validInt)
			fmt.Printf("WG_CONF_MTU=%d\n", summary.MTU)
			fmt.Printf("WG_CONF_LISTEN_PORT=%d\n", summary.ListenPort)
			fmt.Printf("WG_CONF_HAS_DEFAULT_V4=%d\n", defV4)
			fmt.Printf("WG_CONF_HAS_DEFAULT_V6=%d\n", defV6)
			fmt.Printf("WG_CONF_ADDR_V4='%s'\n", strings.Join(summary.AddressesV4, " "))
			fmt.Printf("WG_CONF_ADDR_V6='%s'\n", strings.Join(summary.AddressesV6, " "))
			fmt.Printf("WG_CONF_ALLOWED_V4='%s'\n", strings.Join(summary.AllowedV4, " "))
			fmt.Printf("WG_CONF_ALLOWED_V6='%s'\n", strings.Join(summary.AllowedV6, " "))
			fmt.Printf("WG_CONF_DNS_V4='%s'\n", strings.Join(summary.DNSV4, " "))
			fmt.Printf("WG_CONF_DNS_V6='%s'\n", strings.Join(summary.DNSV6, " "))
			fmt.Printf("WG_CONF_DOMAIN_PEERS='%s'\n", strings.Join(domainPeers, " "))
			if !summary.Valid {
				fmt.Printf("WG_CONF_ERROR=%q\n", strings.Join(summary.Errors, "; "))
				os.Exit(1)
			}
			return
		}
		writeJSON(summary)
		if !summary.Valid {
			os.Exit(1)
		}

	case "link-up":
		fs := flag.NewFlagSet("link-up", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "interface name")
		confPath := fs.String("conf", "", "path to wg0.conf")
		mode := fs.String("mode", "kernel", "kernel or userspace")
		mtuFlag := fs.Int("mtu", 0, "override MTU (0 uses conf or 1420)")
		_ = fs.Parse(args)
		if *confPath == "" {
			fatal("--conf is required")
		}
		cfg, err := ParseConfigFile(*confPath)
		if err != nil {
			fatal("parse conf: %v", err)
		}
		mtu := cfg.Interface.MTU
		if *mtuFlag > 0 {
			mtu = *mtuFlag
		}
		if mtu <= 0 {
			mtu = 1420
		}
		if *mode == "kernel" {
			if err := EnsureKernelLink(*iface, mtu); err != nil {
				fatal("%v", err)
			}
		}
		if err := SetLinkAddressesAndUp(*iface, cfg.Interface.Addresses, mtu); err != nil {
			fatal("%v", err)
		}

	case "link-down":
		fs := flag.NewFlagSet("link-down", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "interface name")
		_ = fs.Parse(args)
		if err := DeleteLink(*iface); err != nil {
			fatal("%v", err)
		}

	case "apply":
		fs := flag.NewFlagSet("apply", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "interface name")
		confPath := fs.String("conf", "", "path to wg0.conf")
		uapi := fs.String("uapi", "", "optional userspace UAPI unix socket path")
		fwmarkStr := fs.String("fwmark", "0xca6c", "fwmark for outer UDP packets (hex or dec)")
		prefer := fs.String("prefer", "auto", "endpoint IP family preference: auto|v4|v6")
		_ = fs.Parse(args)
		if *confPath == "" {
			fatal("--conf is required")
		}
		fw, err := parseUint32Flexible(*fwmarkStr)
		if err != nil {
			fatal("invalid --fwmark: %v", err)
		}
		cfg, err := ParseConfigFile(*confPath)
		if err != nil {
			fatal("parse conf: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := ApplyWireGuardConfig(ctx, *iface, cfg, *uapi, fw, *prefer); err != nil {
			fatal("%v", err)
		}

	case "daemon":
		fs := flag.NewFlagSet("daemon", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "interface name")
		uapi := fs.String("uapi", "", "UAPI unix socket path")
		mtu := fs.Int("mtu", 1420, "TUN MTU")
		verbose := fs.Bool("verbose", false, "enable verbose logging")
		_ = fs.Parse(args)
		if err := runUserspaceDaemon(*iface, *uapi, *mtu, *verbose); err != nil {
			fatal("%v", err)
		}

	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "interface name")
		uapi := fs.String("uapi", "", "optional userspace UAPI unix socket path")
		_ = fs.Parse(args)
		writeJSON(GetWireGuardStatus(*iface, *uapi))

	case "set-endpoint":
		fs := flag.NewFlagSet("set-endpoint", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "interface name")
		pubkey := fs.String("pubkey", "", "peer public key")
		endpoint := fs.String("endpoint", "", "host:port")
		uapi := fs.String("uapi", "", "optional userspace UAPI unix socket path")
		fwmarkStr := fs.String("fwmark", "0xca6c", "fwmark for DNS query")
		prefer := fs.String("prefer", "auto", "auto|v4|v6")
		_ = fs.Parse(args)
		if *pubkey == "" || *endpoint == "" {
			fatal("--pubkey and --endpoint are required")
		}
		fw, err := parseUint32Flexible(*fwmarkStr)
		if err != nil {
			fatal("invalid --fwmark: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resolved, err := SetPeerEndpoint(ctx, *iface, *pubkey, *endpoint, *uapi, fw, *prefer)
		if err != nil {
			fatal("%v", err)
		}
		fmt.Println(resolved)

	case "resolve":
		fs := flag.NewFlagSet("resolve", flag.ExitOnError)
		endpoint := fs.String("endpoint", "", "host:port")
		fwmarkStr := fs.String("fwmark", "0xca6c", "fwmark for DNS query")
		prefer := fs.String("prefer", "auto", "auto|v4|v6")
		_ = fs.Parse(args)
		if *endpoint == "" {
			fatal("--endpoint is required")
		}
		fw, err := parseUint32Flexible(*fwmarkStr)
		if err != nil {
			fatal("invalid --fwmark: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ua, err := ResolveEndpoint(ctx, *endpoint, *prefer, fw)
		if err != nil {
			fatal("%v", err)
		}
		fmt.Println(ua.String())

	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `wg-ufi %s - All-in-one WireGuard controller for UFI-TOOLS (ZTE U30 Air / F50)

Usage:
  wg-ufi probe
  wg-ufi genkey | pubkey | genpsk | genkeypair
  wg-ufi parse-conf --conf <file>
  wg-ufi link-up --iface wg0 --conf <file> [--mode kernel|userspace] [--mtu 1420]
  wg-ufi link-down --iface wg0
  wg-ufi apply --iface wg0 --conf <file> [--uapi <sock>] [--fwmark 0xca6c] [--prefer auto|v4|v6]
  wg-ufi daemon --iface wg0 --uapi <sock> [--mtu 1420] [--verbose]
  wg-ufi status --iface wg0 [--uapi <sock>]
  wg-ufi set-endpoint --iface wg0 --pubkey <key> --endpoint <host:port> [--uapi <sock>] [--fwmark 0xca6c] [--prefer auto|v4|v6]
  wg-ufi resolve --endpoint <host:port> [--fwmark 0xca6c] [--prefer auto|v4|v6]
`, version)
}
