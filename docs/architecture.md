# UFI-TOOLS WireGuard 插件架构设计方案

> 适用目标：**中兴 U30 Air / F50 等展锐平台随身 WiFi**，运行 **`kanoqwq/UFI-TOOLS` v4.1.x 完整版**（已开启「高级功能」获取 Root Shell）。  
> 设计依据：深度对齐 `kanoqwq/UFI-TOOLS` 源码（`pluginsModule.kt`、`main.js`、`requests.js`、`utils.js`、`samba_exec.sh`）以及官方插件商店中最新网络类插件（`Tailscale组网插件.js`、`EasyTier组网插件1.4.js`、`猫猫Clash(Mihomo)插件2.4.js`、`硬件转发开关.js`）的架构规范与 Android 网络排坑经验。

---

## 1. 现有 UFI-TOOLS 插件框架逻辑梳理

通过分析 `kanoqwq/UFI-TOOLS` 仓库与官方商店插件，UFI-TOOLS 的插件框架具有以下核心机制：

| 机制维度 | 实现方式与约束 |
| :--- | :--- |
| **存储与注入** | 前端插件文本保存在 App `SharedPreferences`（`kano_plugin_store`），经 `POST /api/set_custom_head`（后端硬上限 **5 MB**）持久化，页面加载时 `GET /api/get_custom_head` 解析 `<!-- [KANO_PLUGIN_START] 名称 --> ... <!-- [KANO_PLUGIN_END] 名称 -->` 并动态插入 `<style>` / `<script>` 到 `document.head`。支持拖拽排序和 `[kano_disabled]` 注释停用。 |
| **UI 挂载规范** | 独立面板类插件统一挂载在 `.functions-container` 之后（`insertAdjacentHTML('afterend', ...)`），使用内置 `collapseGen()` 实现折叠与状态记忆，复用 `createToast()`、`createFixedToast()`、`createFormToast()` 及主题 CSS 变量（`--dark-card-bg`、`--dark-btn-color-active`、`--dark-text-color` 等）。 |
| **Root 命令执行** | 前端通过全局 `runShellWithRoot(cmd, timeout)` 调用 `POST /api/root_shell`（自动携带 `kano-t`/`kano-sign`/`authorization` 签名头），经 `socat` UNIX Socket（`/data/data/com.minikano.f50_sms/files/kano_root_shell.sock`）在设备端以 `root` 运行 `/system/bin/sh`（单次超时上限 **100 秒**）。 |
| **文件读写与上传** | 写配置/上传安装包统一走 `POST /api/upload_img`（流式落盘至 `/data/data/com.minikano.f50_sms/files/uploads/<uuid>.<ext>`，后端无硬性大小限制），再由 `runShellWithRoot` `mv` 至 `/data/<plugin_dir>/`；导出备份/日志则 `cp` 到 `uploads/` 后通过 `GET /api/uploads/<file>` 触发下载。 |
| **开机自启与保活** | 高级功能的 `samba_exec.sh` 在系统启动窗口内自动执行 `/sdcard/ufi_tools_boot.sh`，并且每 30 秒执行 `/sdcard/ufi_tools_schedule.sh`。插件通过 `grep -qxF ... /sdcard/ufi_tools_boot.sh \|\| echo ... >> /sdcard/ufi_tools_boot.sh` 注册自启，卸载时 `sed -i` 清理。 |
| **预置系统工具** | `/data/data/com.minikano.f50_sms/files/` 下已内置 `curl`、`jq`、`socat`、`ttyd`、`sha256`、`ufi_req` 等工具；但 Android 原生 shell 为 `mksh`（**无 `bash`**），且 `/system/etc`、`/var/run` 默认只读或不存在。 |

> [!WARNING]
> **规避现有社区插件的常见坑点**  
> 部分旧插件存在全局 ID/函数冲突（如 `EasyConnect_VPN.js` 误复用 `kanoSaveFrpConfig`，`OpenList` 复用 `IFRAME_KANO`/`mm_iframe`）。本插件全部 DOM ID、存储键与全局命名空间均严格隔离在 `KANO_WG_*` / `window.__KANO_WG__` 下。

---

## 2. 整体架构设计

采用与 `EasyTier` / `Tailscale` 一致的 **「前端单文件 JS 插件 + 设备端 `/data/kano_wireguard/` 独立运行时」** 两层架构，但针对 WireGuard 在 Android 随身 WiFi 上的痛点做了关键优化：**单一静态 ARM64 二进制 `wg-ufi` + 纯 POSIX `service.sh`**。

```mermaid
flowchart LR
    subgraph Browser["浏览器 Web UI (http://192.168.0.1:2333)"]
        UI["WireGuard组网插件.js\n(折叠面板 / 配置编辑 / 密钥生成 / Peer实时状态 / 诊断)"]
    end

    subgraph UFI["UFI-TOOLS App (Ktor Server :2333)"]
        API_SH["POST /api/root_shell\n(socat -> /system/bin/sh)"]
        API_UP["POST /api/upload_img\nGET /api/uploads/*"]
    end

    subgraph Device["U30 Air 设备端 (/data/kano_wireguard/)"]
        SVC["service.sh (POSIX mksh)\n生命周期 / 策略路由 / SFP / 热点NAT / DDNS保活"]
        BIN["bin/wg-ufi (单一静态 linux/arm64 Go 二进制)\nNetlink内核态 + wireguard-go用户态 + wgctrl JSON"]
        CONF["conf/*.conf & settings.conf"]
        BOOT["/sdcard/ufi_tools_boot.sh\n(开机自启)"]
    end

    subgraph Kernel["Android Linux 网络栈"]
        WG_K["内核态 wg0 (优先, CONFIG_WIREGUARD=y)"]
        WG_U["用户态 wg0 (回退, /dev/tun + UAPI sock)"]
        NET["ip rule 策略路由 + iptables NAT/MSS + SFP关闭"]
    end

    UI -->|"runShellWithRoot"| API_SH
    UI -->|"上传配置/离线包 & 导出备份"| API_UP
    API_SH --> SVC
    API_UP -->|"mv / cp"| CONF
    SVC --> BIN
    SVC --> NET
    BOOT -.->|"开机拉起"| SVC
    BIN -->|"优先检测 Netlink"| WG_K
    BIN -.->|"内核不支持时回退"| WG_U
    WG_K --- NET
    WG_U --- NET
```

---

## 3. 核心技术方案（针对 U30 Air / 展锐 Android 深度适配）

### 3.1 数据面双模自动适配：`wg-ufi` 单一静态二进制

官方 `wg-quick` 强依赖 `bash`、`resolvconf`、`iptables-restore` 及动态链接 `wg`，直接移植到 Android 随身 WiFi 极易水土不服。本方案使用 Go 交叉编译一个 **零依赖静态 `linux/arm64` 二进制 `wg-ufi`**（集成 `golang.zx2c4.com/wireguard` 与 `wgctrl`），同时覆盖所有能力：

1. **自动模式（`WG_MODE=auto`，默认）**：
   - 启动时先探测内核是否支持原生 WireGuard（尝试 `ip link add dev wg_probe type wireguard` 并立即删除，或检查 `/sys/module/wireguard`）。
   - **内核态优先**：U30 Air（Android 13 / GKI 5.10 或 5.15 内核）通常原生编译了 `CONFIG_WIREGUARD=y`。命中时直接通过 Netlink 配置内核 `wg0` 接口，**零用户态拷贝、低 CPU 占用、线速吞吐**。
   - **用户态无缝回退**：若遇到裁剪了内核 WireGuard 模块的固件/机型，自动启动内置 `wireguard-go` 守护进程，自动兼容 `/dev/net/tun` 与 Android 常见的 `/dev/tun`，并将 UAPI Unix Socket 建在可写路径 `/data/kano_wireguard/run/<iface>.sock`（彻底避开 Android `/var/run` 不存在/只读的问题）。
2. **统一 CLI 子命令**（供 `service.sh` 与 Web UI 调用）：
   - `wg-ufi probe`：输出 JSON（内核 WireGuard 支持状态、`/dev/tun` 可用性、当前架构）
   - `wg-ufi genkey` / `wg-ufi pubkey` / `wg-ufi genpsk`：本地安全生成 Curve25519 密钥对与预共享密钥
   - `wg-ufi apply --iface wg0 --conf /data/kano_wireguard/conf/wg0.conf [--uapi /data/kano_wireguard/run/wg0.sock]`：解析标准 `wg0.conf`（支持 `[Interface]` + 多 `[Peer]`、域名 Endpoint 自动解析与 `FwMark` 注入），通过 `wgctrl` 下发配置
   - `wg-ufi daemon --iface wg0 --uapi /data/kano_wireguard/run/wg0.sock`：用户态 TUN 守护模式
   - `wg-ufi status --iface wg0 --json`：返回结构化 JSON（运行模式、公钥、监听端口、每个 Peer 的 Endpoint、最后握手时间、RX/TX 字节数、AllowedIPs），方便前端直接渲染在线卡片与实时流量

### 3.2 Android 策略路由、防回环与不掉管理后台（核心排坑）

结合 `rex_Tailscale/service.sh` 与 `kano_EasyTier/service.sh` 在 U30 Air 上的实测经验，WireGuard 路由由 `service.sh` 统一接管，完全绕开 `wg-quick` 的兼容性问题：

1. **展锐硬件转发（SFP）自动处理**：
   - 展锐 T760 开启 `/proc/net/sfp/enable = 1` 时，热点转发报文会绕过 Linux Netfilter/TUN 栈导致 WireGuard 无法通信或网页打不开。
   - `settings.conf` 默认开启 `DISABLE_SFP_ON_START="true"`：启动 WireGuard 时自动写入 `echo 0 > /proc/net/sfp/enable`（并记录启动前原值，停止时按需恢复）。
2. **外层加密 UDP 流量防回环（`FwMark` 路由）**：
   - 自动探测真实蜂窝/WAN 路由表（与 `rex_Tailscale` 同逻辑，从 `ip route show table all` 提取非 `dummy`/`lo` 的 `default` 路由所在表 `<WAN_TABLE>`）。
   - 为 WireGuard 接口固定设置 `FwMark = 0xca6c`（51820），并添加策略路由：
     - `ip rule add fwmark 0xca6c lookup <WAN_TABLE> priority 5240`
     - `ip -6 rule add fwmark 0xca6c lookup <WAN_TABLE> priority 5240`
   - 这样即使 `AllowedIPs = 0.0.0.0/0, ::/0`（全局代理模式），WireGuard 外层加密 UDP 包依然稳定走蜂窝/WAN 出站，绝不死循环。
3. **内网子网模式 vs 全局出口模式（精细 `ip rule` 优先级）**：
   - **防劫持与多插件共存**：参考 `EasyTier`（优先级 `1048`，位于 OpenWrt 虚拟机插件 `1050` 之前）和 `Tailscale`（回程防 Mihomo 劫持优先级 `100`）：
     - 回程防劫持：`ip rule add iif wg0 lookup main priority 100`
     - LAN 与本机管理网段强放行（防止全局模式锁死 `192.168.0.1:2333`）：自动读取当前 LAN/AP 接口网段（如 `192.168.0.0/24`）并添加 `priority 1040 to <LAN_CIDR> lookup main`
     - **子网分流模式**（`AllowedIPs` 不含 `0.0.0.0/0`）：逐条将对端 CIDR 添加至 `ip route replace <cidr> dev wg0 table 51820` + `ip rule add priority 1048 to <cidr> lookup 51820`
     - **全局出口模式**（`AllowedIPs` 含 `0.0.0.0/0` 或 `::/0`）：在专属路由表 `51820` 写入 `default dev wg0`，规则为 `ip rule add priority 5250 not fwmark 0xca6c lookup 51820`（位于 `1040` LAN 放行与 `5240` `fwmark` 出站规则之后！）
4. **热点转发（AP / USB 共享 WireGuard）**：
   - 开启 `echo 1 > /proc/sys/net/ipv4/ip_forward`（IPv6 按需开 `forwarding`）。
   - 创建独立防火墙链 `WG_HOTSPOT`（避免与系统链或 Tailscale/EasyTier 冲突）：
     - `iptables -I FORWARD 1 -j WG_HOTSPOT`
     - 放行 `WG_HOTSPOT` 进出 `wg0` 与 `ESTABLISHED,RELATED`
     - `iptables -t nat -I POSTROUTING -o wg0 -j MASQUERADE`（可选关闭 SNAT 以支持双向站点互联 Site-to-Site）
     - **TCP MSS Clamping（关键）**：`iptables -t mangle -I FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`，解决 5G 蜂窝链路叠加 WireGuard（默认 MTU 1420 / 建议 1280~1400）时部分 HTTPS 网页卡死的问题。
5. **服务端模式入站放行**：
   - 若配置了 `ListenPort`（例如 `51820`）并启用服务端入站选项，自动在 `iptables` / `ip6tables` 的 `INPUT` 链添加 UDP 端口放行规则（注意 `samba_exec.sh` 默认仅封禁了 `8080/1146/139/445/5555/5201/5001/5002` 的 IPv6，放行 WireGuard 端口后可直接通过公网 IPv6 直连回家）。
6. **Endpoint 域名定时保活（DDNS 重解析）**：
   - WireGuard 仅在启动时解析一次 Endpoint 域名；当对端宽带公网 IP/DDNS 变化或随身 WiFi 切换基站导致 NAT 映射失效时，需要重新解析。
   - 可选守护进程（或挂入 `/sdcard/ufi_tools_schedule.sh` 每 30 秒检查）：当某 Peer 超过 180 秒无新握手且配置了域名 Endpoint 时，自动重新解析并平滑 `wg-ufi set-endpoint` 刷新，不中断现有隧道。
7. **原子清理与回滚保护**：
   - 所有添加的 `ip rule` / `iptables` 规则和独立路由表 `51820` 均带固定优先级/独立链名，`service.sh stop` 时 100% 干净撤销，不会残留规则导致原设备断网。

---

## 4. 设备端目录结构与 `service.sh` 命令协议

设备端全部文件收口在 `/data/kano_wireguard/`，与 `/data/kano_EasyTier/`、`/data/rex_Tailscale/` 保持一致：

```text
/data/kano_wireguard/
├── bin/
│   └── wg-ufi                 # 单一静态 linux/arm64 二进制（内核Netlink + wireguard-go + CLI）
├── conf/
│   ├── wg0.conf               # 当前激活的标准 WireGuard 配置文件
│   └── profiles/              # 多配置档案目录（如 home.conf / office.conf）
├── flag/
│   ├── active_profile         # 当前选中的配置名（默认 wg0）
│   ├── enableHotspotAccess    # 热点转发开关标记（与 EasyTier/Tailscale 一致）
│   ├── disableSfp             # 启动时自动关闭展锐硬件转发标记
│   ├── wan_table              # 启动时记录的 WAN 路由表，供 stop 精确清理
│   └── sfp_prev               # 启动前的 /proc/net/sfp/enable 原值
├── run/
│   ├── wg0.pid                # 用户态模式 PID
│   ├── wg0.sock               # 用户态模式 UAPI Socket
│   └── watch.pid              # Endpoint 保活监控 PID
├── settings.conf              # 运行模式(auto/kernel/userspace)、MTU、SNAT、DNS、DDNS间隔
├── service.sh                 # POSIX /system/bin/sh 主控制脚本
└── wireguard.log              # 运行日志（自动 2MB 轮转）
```

`service.sh` 对前端暴露的统一子命令接口：

| 子命令 | 作用 |
| :--- | :--- |
| `start` / `stop` / `restart` | 启动、彻底清理停止、重启 WireGuard 隧道及路由/防火墙规则 |
| `status_json` | 合并接口状态、内核/用户态标识、SFP 状态、热点转发状态、开机自启状态及 `wg-ufi status --json` 输出 |
| `probe` | 探测设备内核版本、架构、是否原生支持内核 WireGuard、`/dev/tun`、AP 接口与 WAN 路由表 |
| `genkeypair` | 生成一组 `PrivateKey` / `PublicKey` / `PresharedKey` JSON |
| `enable_ap_access` / `disable_ap_access` | 实时开关热点转发（NAT + `WG_HOTSPOT` 链 + TCP MSS Clamping） |
| `toggle_sfp 0\|1` | 实时切换展锐硬件转发 `/proc/net/sfp/enable` |
| `list_profiles` / `switch_profile <name>` / `delete_profile <name>` | 多配置文件管理与一键切换 |
| `ping <target>` / `diag` | 隧道连通性测试 + 输出 `ip addr`/`ip rule`/`ip route table 51820`/`iptables -S WG_HOTSPOT` 诊断快照 |
| `ddns_watch` | 后台定时检测失联 Peer 并重解析域名 Endpoint |

---

## 5. 前端插件 UI 与交互设计（`WireGuard组网插件.js`）

单文件 JS 插件，直接通过 UFI-TOOLS 后台「插件功能」拖拽上传保存即可生效，风格与原生 UFI-TOOLS 及 `Tailscale` / `EasyTier` 插件完全一致：

1. **挂载位置**：插入 `.functions-container` 后，使用 `collapseGen("#collapse_wg_btn", "#collapse_wg", "#collapse_wg", ...)`，折叠状态记忆在 `localStorage`，**面板折叠时自动停止轮询**，不消耗设备和浏览器资源。
2. **未安装态（双渠道部署，无需依赖第三方网盘）**：
   - 提供 **「上传离线包 `kano_wireguard.zip` 一键部署」**（走 `/api/upload_img` 上传到设备后自动解压、赋权、生成默认配置并校验 `wg-ufi probe`），方便本地直接开发测试；
   - 同时保留 **「自定义 URL 在线下载安装」**（支持填入自建链接或后续上架官方插件源 `pan.kanokano.cn`），带实时下载进度 Toast。
3. **已安装态顶部状态条**：
   - 实时徽章：运行状态（🟢 运行中 / 🔴 已停止）、数据面模式（⚡ 内核态 / 🧸 用户态）、本机虚拟 IP、SFP 状态提示（若 SFP=1 且隧道开启则高亮提醒）、总 RX / TX 流量。
4. **控制按钮区**：
   - `启动 / 重启`、`停止`、`开机自启`（高亮态 `var(--dark-btn-color-active)`）、`热点转发`（高亮态）、`关闭硬件转发(SFP)`、`密钥生成器`（弹窗一键生成私钥/公钥/PSK 并可直接填入配置或生成对端 Peer 片段）、`导入 .conf`、`导出配置`、`网络诊断`（Ping + 路由/规则排查弹窗）、`卸载`（连续点击三次防误触）。
5. **主体双栏布局**（桌面端两栏并排，移动端自动折行）：
   - **左栏：WireGuard 配置文件编辑器（`wg0.conf`）**
     - 顶部支持配置档案下拉切换（`wg0` / 新建配置 / 预设模板：客户端子网组网、客户端全局出口、IPv6 服务端）
     - 标准 `wg0.conf` 文本编辑区（等宽字体、`spellcheck="false"`），提供「保存并重启」「重新读取」「校验语法」按钮
     - 自动支持 `DNS = ...`、`MTU = ...`、`Table = ...` 等常见标准 `wg-quick` 字段（由 `service.sh` 优雅解析或忽略，用户直接粘贴路由器/VPS 导出的 `.conf` 即可用，无需手工删改！）
   - **右栏：Peer 实时状态 / 运行日志双标签视图**
     - **Peer 实时卡片视图（默认）**：每 3 秒轮询 `service.sh status_json`，清晰展示每个 Peer 的公钥缩略、Endpoint、AllowedIPs、最近握手耗时（绿色 `<3m` / 橙色超时）、实时接收/发送字节数；
     - **运行日志视图**：展示 `wireguard.log` 最近 60 行，支持手动刷新与一键导出日志文件。

---

## 6. 安全与健壮性保障

- **口令安全提醒**：沿用官方 `EasyTier`/`Tailscale` 习惯检测弱口令（如默认 `admin`），但改为**显眼警告提示**（或可选确认后继续），既保障安全又不阻断局域网调试。
- **私钥保护**：配置文件权限统一 `chmod 600`；导出日志时自动脱敏 `PrivateKey` / `PresharedKey`；页面退出或面板折叠清理定时器。
- **防锁死保护**：启动全局出口模式（`0.0.0.0/0`）前强制写入高优先级 LAN 放行规则，保证 `192.168.0.1:2333` 管理页始终可达。
- **单命令超时安全**：下载、解压与 ping 等长耗时操作均按 `Tailscale组网插件.js` 的异步后台 + 轮询模式实现，绝不触碰 `/api/root_shell` 的 100 秒硬超时上限。
