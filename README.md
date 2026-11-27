# UFI-TOOLS WireGuard 组网插件（ZTE U30 Air / F50 · OpenWrt 客户端深度适配）

面向 **中兴 U30 Air / F50** 等展锐 T760（`ums9620` / `arm64-v8a` / Android 13）随身 WiFi 的 **[kanoqwq/UFI-TOOLS](https://github.com/kanoqwq/UFI-TOOLS) v4.1.x** 原生 WireGuard 客户端插件，重点针对**搭配 OpenWrt WireGuard 服务端**的使用场景深度优化。

---

## 核心特性

- **原生内核态 WireGuard 优先 + 用户态自动回退**：
  - 实测 ZTE U30 Air（`Linux 5.4.254`）原生内置 `CONFIG_WIREGUARD=y`（`1.0.0`），但系统无 `wg` 且自带 `iproute2-ss171113` 不支持 `type wireguard`。
  - 本项目交叉编译零依赖静态 `linux/arm64` 二进制 **`wg-ufi`**，直接通过 **Linux RTNL Netlink** 创建/管理内核 `wg0` 接口并用 **`wgctrl` Generic Netlink** 下发密钥与 Peer，零用户态拷贝、低功耗满速转发；若遇未编译内核模块的机型则自动回退内置 `wireguard-go`（自定义 `/data/kano_wireguard/run/wg0.sock`，避开 Android 无 `/var/run` 的坑）。
- **Android 无 `/etc/resolv.conf` 原生 DDNS 解析与防回环**：
  - `wg-ufi` 内置 Android DNS 发现与 `SO_MARK = 0xca6c` 标记查询，支持 **IPv4 / 纯 IPv6 AAAA / 双栈 DDNS**，即使在全局 `0.0.0.0/0` 模式下也能穿透隧道直连蜂窝 `sipa_eth0` 重解析 OpenWrt 变动后的公网 IP/IPv6，**无需 `mount --bind /system/etc`**。
- **针对 U30 Air 实机网络栈深度排坑**：
  - 自动适配蜂窝 WAN 表（`sipa_eth0` / `table 1013`）与热点桥口（`br0` / `192.168.0.0/24`），策略路由优先级 `100 ~ 5250` 位于系统规则之前，防回环、不掉 `192.168.0.1:2333` 管理页。
  - 启动时自动确保展锐硬件转发 `/proc/net/sfp/enable = 0`，避免流量绕过 Netfilter/WireGuard。
  - 针对 U30 Air 内核未开启 `CONFIG_IP6_NF_NAT` 的实测特性，热点转发对 IPv4 自动启用 `MASQUERADE` + 双向 **TCP MSS Clamping**，同时避免对 IPv6 误加 NAT 规则导致报错；**外层使用公网 IPv6 连接 OpenWrt 完全原生支持**。
- **一键切换「仅内网分流」↔「全局出口」**：
  - 无需反复修改 `.conf`，在 UFI-TOOLS 面板顶部直接切换 `跟随配置 / 仅内网分流 / 全局 IPv4 出口`、热点 SNAT、DDNS 断联保活与 Endpoint IPv6 偏好。
- **双渠道免网盘安装**：
  - 支持直接从本仓库 **GitHub Releases 一键在线安装**（内置 GitHub 镜像加速切换），也支持在浏览器中**直接上传本地离线包 `kano_wireguard.zip`**。

---

## 快速安装指南

1. 确认 U30 Air 已安装 **UFI-TOOLS v4.1.x 完整版**，并已在后台开启 **「高级功能」**（Root Shell）。
2. 从 [Releases](https://github.com/XiaoLrrr/ufi-tools-wireguard/releases/latest) 下载前端单文件插件 **`WireGuard组网插件.js`**（如需离线安装，同时下载 **`kano_wireguard.zip`**）。
3. 打开 `http://192.168.0.1:2333/` -> **插件功能** -> 导入 `WireGuard组网插件.js` 并保存刷新页面。
4. 展开 **「WireGuard 组网 (OpenWrt 客户端)」** 面板，选择：
   - **🚀 在线一键安装**（如直连 GitHub 较慢，先点「切换 GitHub 镜像加速」），或
   - **📦 上传离线包 `kano_wireguard.zip` 部署**。

---

## 搭配 OpenWrt WireGuard 配置要点

### 1. OpenWrt 服务端（LuCI -> 网络 -> 接口 -> WireGuard）
- 在 U30 Air 插件面板点击 **「生成密钥」**，将生成的 **本机公钥**（及可选 `PresharedKey`）填入 OpenWrt 对应 Peer：
  - **常规模式（默认开启 U30 Air 热点 SNAT，无需改 OpenWrt 路由）**：OpenWrt Peer 的 `Allowed IPs` 填 U30 Air 的隧道 IP，例如 `10.66.0.2/32`。
  - **双向站点互通模式（关闭 U30 Air 热点 SNAT）**：OpenWrt Peer 的 `Allowed IPs` 填 `10.66.0.2/32, 192.168.0.0/24` 并勾选 `路由允许的 IP (Route Allowed IPs)`，即可从家里 OpenWrt 内网直接访问 U30 Air 热点下的设备。
- 防火墙：确保 OpenWrt WAN 放行 WireGuard UDP 端口（如 `51820`），且 WireGuard 接口加入 `lan` 或配置了 `wg <-> lan / wan` 转发与伪装（Masquerading）。

### 2. U30 Air 客户端配置（`wg0.conf`）
可直接粘贴 OpenWrt LuCI 导出的 `.conf`，也可套用内置模板：

```ini
[Interface]
PrivateKey = <U30 Air 客户端私钥>
Address = 10.66.0.2/24
MTU = 1420

[Peer]
PublicKey = <OpenWrt 服务端公钥>
# PresharedKey = <可选预共享密钥>
Endpoint = your-openwrt-ddns.example.com:51820
# 仅访问 OpenWrt 内网填子网；如需支持随时切全局出口可填 0.0.0.0/0 再在面板选「仅内网分流」
AllowedIPs = 10.66.0.0/24, 192.168.1.0/24
PersistentKeepalive = 25
```

> **提示**：蜂窝侧 IPv4 通常在运营商 CGNAT 下，建议务必保留 `PersistentKeepalive = 25`；若 OpenWrt 端是动态公网 IP/IPv6，请开启面板上的 **DDNS 保活**。

---

## 从源码构建

本地需要 Go 1.24+：

```powershell
.\scripts\build.ps1
```

产物将输出至 `dist/`：
- `dist/kano_wireguard.zip`（设备端离线安装包，含静态 `linux/arm64` `bin/wg-ufi`、`service.sh`、`settings.conf`、`conf/wg0.conf.example`）
- `dist/WireGuard组网插件.js`（UFI-TOOLS 前端单文件插件）
- `dist/SHA256SUMS.txt`

---

## 目录结构

```text
├── cmd/wg-ufi/          # Go 静态二进制源码 (Netlink + wgctrl + wireguard-go 回退 + Android DDNS 解析)
├── device/
│   ├── service.sh       # Android mksh 兼容服务脚本 (策略路由 / SFP / 热点转发 / MSS / DDNS 守护)
│   ├── settings.conf    # 默认运行时策略配置
│   └── wg0.conf.example # OpenWrt 客户端配置示例
├── plugin/
│   └── WireGuard组网插件.js  # UFI-TOOLS v4.1.x 单文件前端插件
├── scripts/build.ps1    # Windows 一键测试、交叉编译与打包脚本
└── docs/architecture.md # 完整架构设计与实机探查记录
```
