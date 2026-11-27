# UFI-TOOLS WireGuard 插件架构设计与 U30 Air 实机适配说明

## 1. ZTE U30 Air 实机探查基准（`U30Air_SSV1.0.0B14`）

通过实际设备只读探查确认的底层环境：

- **平台 / 内核**：`ums9620`（展锐 T760）/ `arm64-v8a` / Android 13 / `Linux 5.4.254-android12-9`（SELinux `Permissive`）
- **内核 WireGuard**：`CONFIG_WIREGUARD=y`（`/sys/module/wireguard/version = 1.0.0`），同时 `CONFIG_TUN=y`（`/dev/tun` & `/dev/net/tun`）可用
- **系统工具限制**：无内置 `wg`/`wg-quick`，`/system/bin/ip` 为旧版 `iproute2-ss171113`（不支持 `ip link add ... type wireguard`）
- **Netfilter 内核能力**：
  - 支持：`CONFIG_IP_MULTIPLE_TABLES=y`、`CONFIG_IPV6_MULTIPLE_TABLES=y`、`CONFIG_IP_NF_NAT=y`、`CONFIG_IP_NF_TARGET_MASQUERADE=y`、`CONFIG_NETFILTER_XT_TARGET_TCPMSS=y`、`CONFIG_NETFILTER_XT_MATCH_MARK=y`
  - **未编译**：`CONFIG_IP6_NF_NAT`（因此热点转发仅对 IPv4 启用 `MASQUERADE`，IPv6 不调用 `-t nat` 避免报错；外层使用 IPv6 Endpoint 连 OpenWrt 仍完全原生支持）
- **实际接口拓扑**：
  - 蜂窝 WAN：`sipa_eth0`（表 `sipa_eth0` / `1013`，MTU `1500`，支持公网 IPv6）
  - 热点 LAN 桥口：`br0`（`192.168.0.1/24`，桥接 `wlan0`，表 `br0` / `97`）
  - 展锐硬件转发开关：`/proc/net/sfp/enable`（需置 `0` 防止绕过 Netfilter）

## 2. 策略路由优先级规划

系统原有策略从 `priority 9999` / `10000` / `21000` (`iif br0 lookup sipa_eth0`) 开始，本插件规则严格限定在 `100 ~ 5250` 并独立使用路由表 `51820`：

| Priority | 规则 | 作用 |
| :--- | :--- | :--- |
| `100` | `iif wg0 lookup main` | 回程直达本机/LAN，防止被其他代理插件劫持 |
| `1040` | `to <LAN_CIDR> lookup main` | 永久放行 `192.168.0.0/24`，全局模式不掉 `192.168.0.1:2333` 管理后台 |
| `1048` | `to <SUBNET_CIDR> lookup 51820` | 子网分流模式下定向将 OpenWrt 内网段送入 `wg0` |
| `5240` | `fwmark 0xca6c lookup <WAN_TABLE>` | WireGuard 外层加密 UDP 与 `wg-ufi` DDNS 解析直出蜂窝 `sipa_eth0`（IPv4/IPv6 双栈防回环） |
| `5241` | `fwmark 0xca6c unreachable` | 蜂窝瞬断防回环兜底，阻止标记流量跌落至全局表 `51820` |
| `5250` | `from all lookup 51820` | 全局出口模式下将剩余流量送入 `default dev wg0`（兼容旧版 `iproute2-ss171113`，不依赖 `not fwmark`） |

## 3. 设备端部署目录

```text
/data/kano_wireguard/
├── bin/wg-ufi            # 静态 linux/arm64 Go 二进制（RTNL Netlink + wgctrl + wireguard-go + SO_MARK DNS）
├── conf/
│   ├── wg0.conf          # 默认配置（chmod 600）
│   └── profiles/*.conf   # 多配置档案
├── flag/
│   ├── active_profile
│   ├── enableHotspotAccess
│   ├── wan_table
│   └── sfp_prev
├── run/
│   ├── active_mode
│   ├── wg0.pid / wg0.sock
│   └── watch.pid
├── settings.conf
├── service.sh
└── wireguard.log         # 自动 2MB 轮转
```
