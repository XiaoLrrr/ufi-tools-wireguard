# UFI-TOOLS WireGuard 组网插件（v2 · 客户端 + 服务端双模版）

面向 **中兴 U30 Air / F50 等展锐平台随身 WiFi**（运行 [`kanoqwq/UFI-TOOLS`](https://github.com/kanoqwq/UFI-TOOLS) v4.1.x 完整版，已开启「高级功能」）设计的原生 WireGuard 组网插件。

> 当前分支 `feat/v2-client-server` 在原 `main` 基础上重构并新增了**服务端模式（含 IPv4/IPv6 入站自动放行与对端配置成对生成向导）**、**多配置档案管理**、**本地上传离线包一键部署/更新**、**展开/可见性感知防重入轮询**以及 **Android DNS 兜底解析**。

## 核心特性

- **内核态优先 + 用户态无缝回退**：单一零依赖静态 `linux/arm64` 二进制 `wg-ufi`（集成 Linux Netlink 驱动管理 + `wireguard-go` 用户态 TUN 守护 + Curve25519 密钥生成 + INI 语法校验）。在 ZTE U30 Air（`5.4.254-android12-9 aarch64`）上实测原生命中 `/sys/module/wireguard`（`CONFIG_WIREGUARD=y`），实现**零拷贝高速内核态转发**；在不带内核模块的机型上自动回退用户态。
- **深度适配 U30 Air Android 策略路由**：
  - 自动探测蜂窝 WAN 路由表（`sipa_eth0`）与 LAN 桥接接口（`br0` / `192.168.0.0/24`）；
  - `FwMark (51820)` 引导外层加密 UDP 走真实蜂窝路由表，支持 `AllowedIPs = 0.0.0.0/0` 全局出口模式，且高优先级放行本机 LAN 网段（`priority 1042`），**永不锁死 `192.168.0.1:2333` 管理后台**；
  - 独立策略优先级（`105 / 1042 / 1046 / 5242 / 5252`）与独立防火墙链（`WG_HOTSPOT / WG_NAT / WG_MSS / WG_DNS / WG_INPUT`），与 Tailscale、EasyTier、OpenWrt 虚拟机共存，停止时 100% 原子清理。
- **展锐硬件转发（SFP）与热点共享**：自动/手动控制 `/proc/net/sfp/enable`，开启热点转发时自动配置 `ip_forward`、`MASQUERADE`（支持关闭 SNAT 以适配 Site-to-Site）与 `TCPMSS --clamp-mss-to-pmtu`。
- **客户端 + 服务端全场景**：
  - 支持导入标准 `.conf`、多配置档案（`wg0` 及自定义配置）切换、客户端分流/全局/服务端快捷模板；
  - 内置 **🔑 密钥与配对向导**：一键生成本地与对端密钥对及 PSK，服务端模式可直接导出对端手机/电脑可用的 `.conf`；
  - 支持域名 Endpoint 失联自动重解析（DDNS 保活守护）与内置 Ping / 路由表诊断工具。
- **轻量安全轮询**：采用串行防重入 `setTimeout`（3 秒间隔），面板折叠或浏览器切后台自动暂停轮询，避免对 UFI-TOOLS `:2333` 造成连接堆积。

---

## 快速安装

### 方式一：通过 UFI-TOOLS「自定义插件源」一键导入（推荐）

1. 在 UFI-TOOLS 后台打开 **插件功能 → 插件商店**；
2. 在「自定义插件源地址」中填入：
   ```text
   https://raw.githubusercontent.com/XiaoLrrr/ufi-tools-wireguard/feat/v2-client-server/plugins.json
   ```
3. 点击 **加载**（或 **加载 (proxy)**），找到 `WireGuard.js` 点击 **一键安装** 并提交保存；
4. 刷新后展开 **🔐 WireGuard 组网** 面板，直接点击 **🌐 URL 在线安装**（已预填 Release 直链）或上传离线包 `kano_wireguard.zip`。

### 方式二：手动下载 Release 离线部署（无需设备直连 GitHub）

1. 从 [GitHub Releases](https://github.com/XiaoLrrr/ufi-tools-wireguard/releases/tag/v2.0.0) 下载 `WireGuard.js`（或本仓库中的 `plugin/WireGuard组网插件.js`）与 `kano_wireguard.zip`；
2. 在 UFI-TOOLS 后台进入 **插件功能 → 添加插件**，上传 `WireGuard.js` 并点击 **提交**；
3. 页面刷新后展开 **🔐 WireGuard 组网**，点击 **📦 上传 kano_wireguard.zip 一键部署**，选择本地下载好的 `kano_wireguard.zip` 即可完成安装。

---

## 本地构建与打包

需要 Go 1.24+ 与 Node.js（仅用于 JS 语法检查）：

```powershell
.\scripts\build.ps1 -Version 2.0.0
```

产物输出在 `dist/` 目录：`kano_wireguard.zip`、`WireGuard组网插件.js`、`SHA256SUMS.txt`。

---

## 项目结构

```text
ufi-tools-wireguard/
├── cmd/wg-ufi/                 # Go 源码（内核 Netlink + wireguard-go + CLI）
├── device/
│   ├── service.sh              # Android mksh (POSIX) 生命周期/路由/防火墙主控脚本
│   ├── settings.conf           # 默认高级运行设置
│   └── wg0.conf.example        # 默认配置模板
├── plugin/
│   └── WireGuard组网插件.js     # UFI-TOOLS 单文件前端插件
├── scripts/
│   └── build.ps1               # Windows 交叉编译与 POSIX Zip 打包脚本
├── docs/
│   └── architecture.md         # 完整架构设计文档
├── plugins.json                # UFI-TOOLS 自定义插件源清单（规范 v4.1.x）
└── .github/workflows/release.yml
```
