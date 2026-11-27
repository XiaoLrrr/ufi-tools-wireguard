package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const appVersion = "2.0.3"

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "version", "-v", "--version":
		fmt.Printf("wg-ufi %s (%s/%s)\n", appVersion, runtime.GOOS, runtime.GOARCH)

	case "probe":
		fs := flag.NewFlagSet("probe", flag.ExitOnError)
		testCreate := fs.Bool("test-create", false, "尝试通过 Netlink 创建并删除临时接口验证内核支持")
		_ = fs.Parse(args)
		kwg, reason := probeKernelWireGuard(*testCreate)
		tunPath := probeTunPath()
		recommended := "userspace"
		if kwg {
			recommended = "kernel"
		} else if tunPath == "" {
			recommended = "unsupported"
		}
		writeJSON(map[string]any{
			"version":          appVersion,
			"os":               runtime.GOOS,
			"arch":             runtime.GOARCH,
			"kernel_wireguard": kwg,
			"kernel_reason":    reason,
			"tun_path":         tunPath,
			"recommended_mode": recommended,
		})

	case "genkey":
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			fail("生成私钥失败: %v", err)
		}
		fmt.Println(k.String())

	case "genpsk":
		k, err := wgtypes.GenerateKey()
		if err != nil {
			fail("生成预共享密钥失败: %v", err)
		}
		fmt.Println(k.String())

	case "pubkey":
		var raw string
		if len(args) > 0 {
			raw = args[0]
		} else {
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				fail("读取 stdin 失败: %v", err)
			}
			raw = string(b)
		}
		k, err := wgtypes.ParseKey(strings.TrimSpace(raw))
		if err != nil {
			fail("私钥格式无效: %v", err)
		}
		fmt.Println(k.PublicKey().String())

	case "keypair":
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			fail("生成私钥失败: %v", err)
		}
		psk, err := wgtypes.GenerateKey()
		if err != nil {
			fail("生成 PSK 失败: %v", err)
		}
		writeJSON(map[string]string{
			"private_key":   priv.String(),
			"public_key":    priv.PublicKey().String(),
			"preshared_key": psk.String(),
		})

	case "parse-conf":
		fs := flag.NewFlagSet("parse-conf", flag.ExitOnError)
		confPath := fs.String("conf", "", "WireGuard 配置文件路径")
		hideKeys := fs.Bool("hide-keys", true, "隐藏输出中的私钥与 PSK")
		shOut := fs.Bool("sh", false, "以 POSIX shell 变量格式输出（供 service.sh 直接 eval）")
		_ = fs.Parse(args)
		if *confPath == "" {
			fail("必须提供 --conf")
		}
		cfg, err := parseWGConfFile(*confPath)
		if err != nil {
			fail("%v", err)
		}
		if *shOut {
			boolInt := func(b bool) int {
				if b {
					return 1
				}
				return 0
			}
			safeTable := ""
			if cfg.Table == "off" || cfg.Table == "auto" {
				safeTable = cfg.Table
			} else if cfg.Table != "" {
				// Allow only digits or [a-zA-Z0-9_-]
				ok := true
				for _, r := range cfg.Table {
					if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || r == '-') {
						ok = false
						break
					}
				}
				if ok {
					safeTable = cfg.Table
				}
			}
			fmt.Printf("CONF_PUBLIC_KEY='%s'\n", cfg.PublicKey)
			fmt.Printf("CONF_MTU=%d\n", cfg.MTU)
			fmt.Printf("CONF_LISTEN_PORT=%d\n", cfg.ListenPort)
			fmt.Printf("CONF_FWMARK_OFF=%d\n", boolInt(cfg.FwMarkOff))
			if cfg.FwMark != nil {
				fmt.Printf("CONF_FWMARK=%d\n", *cfg.FwMark)
			} else {
				fmt.Printf("CONF_FWMARK=0\n")
			}
			fmt.Printf("CONF_TABLE='%s'\n", safeTable)
			fmt.Printf("CONF_HAS_DEFAULT_V4=%d\n", boolInt(cfg.HasDefaultV4))
			fmt.Printf("CONF_HAS_DEFAULT_V6=%d\n", boolInt(cfg.HasDefaultV6))
			fmt.Printf("CONF_HAS_DOMAIN_PEER=%d\n", boolInt(cfg.HasDomainPeer))
			fmt.Printf("CONF_PEER_COUNT=%d\n", len(cfg.Peers))
			fmt.Printf("CONF_ADDRS_V4='%s'\n", strings.Join(cfg.AddressesV4, " "))
			fmt.Printf("CONF_ADDRS_V6='%s'\n", strings.Join(cfg.AddressesV6, " "))
			fmt.Printf("CONF_ALLOWED_V4='%s'\n", strings.Join(cfg.AllowedIPsV4, " "))
			fmt.Printf("CONF_ALLOWED_V6='%s'\n", strings.Join(cfg.AllowedIPsV6, " "))
			fmt.Printf("CONF_DNS_V4='%s'\n", strings.Join(cfg.DNSV4, " "))
			fmt.Printf("CONF_DNS_V6='%s'\n", strings.Join(cfg.DNSV6, " "))
			return
		}
		if *hideKeys {
			cfg.PrivateKey = ""
			for i := range cfg.Peers {
				if cfg.Peers[i].PresharedKey != "" {
					cfg.Peers[i].PresharedKey = "***"
				}
			}
		}
		writeJSON(cfg)

	case "link-create":
		fs := flag.NewFlagSet("link-create", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "接口名")
		_ = fs.Parse(args)
		if err := createKernelWireGuardLink(*iface); err != nil {
			fail("创建内核 WireGuard 接口 %s 失败: %v", *iface, err)
		}

	case "link-delete":
		fs := flag.NewFlagSet("link-delete", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "接口名")
		_ = fs.Parse(args)
		if err := deleteKernelLink(*iface); err != nil {
			fail("删除接口 %s 失败: %v", *iface, err)
		}

	case "apply":
		fs := flag.NewFlagSet("apply", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "接口名")
		confPath := fs.String("conf", "", "WireGuard 配置文件路径")
		uapi := fs.String("uapi", "", "用户态模式 UAPI Socket 路径（为空则走内核 Netlink）")
		fwmark := fs.Int("fwmark", 51820, "默认 FwMark 值（防回环）")
		_ = fs.Parse(args)
		if *confPath == "" {
			fail("必须提供 --conf")
		}
		cfg, err := parseWGConfFile(*confPath)
		if err != nil {
			fail("解析配置失败: %v", err)
		}
		if *uapi != "" {
			if err := applyUAPIConfig(*uapi, cfg, *fwmark); err != nil {
				fail("下发用户态 WireGuard 配置失败: %v", err)
			}
		} else {
			if err := applyKernelConfig(*iface, cfg, *fwmark); err != nil {
				fail("下发内核 WireGuard 配置失败: %v", err)
			}
		}
		fmt.Printf("ok: applied %d peer(s) to %s\n", len(cfg.Peers), *iface)

	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "接口名")
		uapi := fs.String("uapi", "", "用户态模式 UAPI Socket 路径")
		_ = fs.Parse(args)

		var st *InterfaceStatus
		var err error
		if *uapi != "" {
			if _, statErr := os.Stat(*uapi); statErr == nil {
				st, err = queryUAPIStatus(*iface, *uapi)
			}
		}
		if st == nil {
			st, err = queryKernelStatus(*iface)
		}
		if err != nil || st == nil {
			st = &InterfaceStatus{
				Running:   false,
				Mode:      "stopped",
				Iface:     *iface,
				Addresses: []string{},
				Peers:     []PeerStatus{},
			}
		}
		writeJSON(st)

	case "daemon":
		fs := flag.NewFlagSet("daemon", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "接口名")
		uapi := fs.String("uapi", "/data/kano_wireguard/run/wg0.sock", "UAPI Socket 路径")
		mtu := fs.Int("mtu", 1420, "TUN MTU")
		verbose := fs.Bool("verbose", false, "输出详细日志")
		_ = fs.Parse(args)
		lvl := 1 // LogLevelError
		if *verbose {
			lvl = 2 // LogLevelVerbose
		}
		if err := runUserspaceDaemon(*iface, *uapi, *mtu, lvl); err != nil {
			fail("%v", err)
		}

	case "refresh-endpoints":
		fs := flag.NewFlagSet("refresh-endpoints", flag.ExitOnError)
		iface := fs.String("iface", "wg0", "接口名")
		confPath := fs.String("conf", "", "配置文件路径")
		uapi := fs.String("uapi", "", "用户态模式 UAPI Socket 路径")
		fwmark := fs.Int("fwmark", 51820, "默认 FwMark 值（防回环）")
		staleSec := fs.Int64("stale-sec", 150, "握手超时阈值（秒）")
		forceRebind := fs.Bool("force", false, "蜂窝重拨或基站切换IP变更时强制重绑外层UDP端口并刷新Endpoint")
		_ = fs.Parse(args)
		if *confPath == "" {
			fail("必须提供 --conf")
		}
		cfg, err := parseWGConfFile(*confPath)
		if err != nil {
			fail("解析配置失败: %v", err)
		}
		effMark := effectiveFwMark(cfg, *fwmark)
		var st *InterfaceStatus
		useUAPI := false
		if *uapi != "" {
			if _, statErr := os.Stat(*uapi); statErr == nil {
				st, err = queryUAPIStatus(*iface, *uapi)
				useUAPI = true
			}
		}
		if st == nil {
			st, err = queryKernelStatus(*iface)
		}
		if err != nil || st == nil || !st.Running {
			os.Exit(0)
		}

		curMap := map[string]PeerStatus{}
		for _, p := range st.Peers {
			curMap[p.PublicKey] = p
		}

		canRebind := cfg.ListenPort == 0
		updated := 0
		for _, pc := range cfg.Peers {
			if pc.Endpoint == "" {
				continue
			}
			live, ok := curMap[pc.PublicKey]
			if !ok {
				continue
			}
			isStale := live.LastHandshakeUnix == 0 || live.LastHandshakeAgoS >= *staleSec
			if !*forceRebind && !isStale {
				continue // Healthy handshake and no local WAN change
			}
			resolved, err := resolveEndpoint(pc.Endpoint, 5*time.Second, effMark)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ddns: 解析 %s 失败: %v\n", pc.Endpoint, err)
				continue
			}
			rebind := canRebind && (*forceRebind || isStale)
			if !rebind && resolved.String() == live.Endpoint {
				continue
			}
			if useUAPI {
				err = refreshPeerUAPI(*uapi, pc.PublicKey, resolved, pc.PersistentKeepalive, rebind)
			} else {
				err = refreshPeerKernel(*iface, pc.PublicKey, resolved, pc.PersistentKeepalive, rebind)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "ddns: 刷新 Peer Endpoint 失败: %v\n", err)
				continue
			}
			fmt.Printf("ddns: updated peer %s... endpoint %s -> %s (rebind=%v, force=%v, ago=%ds)\n",
				pc.PublicKey[:8], live.Endpoint, resolved.String(), rebind, *forceRebind, live.LastHandshakeAgoS)
			updated++
		}
		if updated == 0 {
			fmt.Println("ddns: no endpoint changes")
		}

	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`wg-ufi - UFI-TOOLS WireGuard 控制工具 (Kernel Netlink + Userspace wireguard-go)
用法:
  wg-ufi probe [--test-create]
  wg-ufi keypair | genkey | genpsk | pubkey [privkey]
  wg-ufi parse-conf --conf <file> [--hide-keys=true]
  wg-ufi link-create --iface wg0
  wg-ufi link-delete --iface wg0
  wg-ufi apply --iface wg0 --conf <file> [--uapi <sock>] [--fwmark 51820]
  wg-ufi status --iface wg0 [--uapi <sock>]
  wg-ufi daemon --iface wg0 --uapi <sock> [--mtu 1420] [--verbose]
  wg-ufi refresh-endpoints --iface wg0 --conf <file> [--uapi <sock>] [--stale-sec 180]`)
}
