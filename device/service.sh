#!/system/bin/sh
# UFI-TOOLS WireGuard Service Controller (POSIX /system/bin/sh for Android mksh)
# Supports Kernel-space WireGuard (CONFIG_WIREGUARD=y) + Userspace wireguard-go fallback

MODULE_DIR="/data/kano_wireguard"
BIN_DIR="$MODULE_DIR/bin"
CONF_DIR="$MODULE_DIR/conf"
FLAG_DIR="$MODULE_DIR/flag"
RUN_DIR="$MODULE_DIR/run"
SETTINGS_FILE="$MODULE_DIR/settings.conf"
BOOT_SH="/sdcard/ufi_tools_boot.sh"
LOG_FILE="$MODULE_DIR/wireguard.log"
MAX_LOG_BYTES=2097152

BIN="$BIN_DIR/wg-ufi"
AP_ACCESS_FLAG="$FLAG_DIR/enableHotspotAccess"
ACTIVE_PROFILE_FILE="$FLAG_DIR/active_profile"
ACTIVE_MODE_FILE="$FLAG_DIR/active_mode"
WAN_TABLE_FLAG="$FLAG_DIR/wan_table"
SFP_PREV_FLAG="$FLAG_DIR/sfp_prev"
INBOUND_PORT_FLAG="$FLAG_DIR/inbound_port"
WATCH_PID_FILE="$RUN_DIR/ddns_watch.pid"

# Policy routing priorities (chosen to coexist with Android netd 9999..32000,
# Tailscale 100/5240, EasyTier 1048, OpenWrt VM 1050)
PRIO_IIF=105
PRIO_LAN=1042
PRIO_SUBNET=1046
PRIO_FWMARK=5242
PRIO_FWMARK_GUARD=5243
PRIO_DEFAULT=5252

export PATH="/system/bin:/system/xbin:$PATH"
mkdir -p "$BIN_DIR" "$CONF_DIR" "$FLAG_DIR" "$RUN_DIR" 2>/dev/null

# Defaults (overridden by settings.conf)
WG_MODE="auto"
WG_IFACE="wg0"
DEFAULT_MTU="1280"
WG_TABLE="51820"
WG_FWMARK="51820"
DISABLE_SFP_ON_START="true"
DISABLE_SNAT="false"
HOTSPOT_DNS_REDIRECT="true"
IPV6_DEFAULT_ROUTE="false"
BLOCK_HOTSPOT_IPV6="true"
ALLOW_INBOUND_PORT="true"
DDNS_WATCH="true"
DDNS_INTERVAL="25"
DDNS_STALE_SEC="150"

if [ -f "$SETTINGS_FILE" ]; then
    sed -i 's/\r$//' "$SETTINGS_FILE" 2>/dev/null
    . "$SETTINGS_FILE"
fi

UAPI_SOCK="$RUN_DIR/${WG_IFACE}.sock"
DAEMON_PID_FILE="$RUN_DIR/${WG_IFACE}.pid"

log_msg() {
    if [ -f "$LOG_FILE" ]; then
        _sz=$(wc -c < "$LOG_FILE" 2>/dev/null)
        if [ -n "$_sz" ] && [ "$_sz" -ge "$MAX_LOG_BYTES" ]; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S')] log rotated" > "$LOG_FILE"
        fi
    fi
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG_FILE"
}

sanitize_profile_name() {
    echo "$1" | sed 's/\.conf$//' | tr -cd 'a-zA-Z0-9_-'
}

get_active_profile() {
    _p="wg0"
    if [ -f "$ACTIVE_PROFILE_FILE" ]; then
        _raw=$(cat "$ACTIVE_PROFILE_FILE" 2>/dev/null | tr -d '\r\n ')
        _clean=$(sanitize_profile_name "$_raw")
        [ -n "$_clean" ] && _p="$_clean"
    fi
    echo "$_p"
}

get_active_conf() {
    _p=$(get_active_profile)
    echo "$CONF_DIR/${_p}.conf"
}

is_iface_up() {
    ip link show dev "$WG_IFACE" >/dev/null 2>&1
}

is_daemon_running() {
    [ -f "$DAEMON_PID_FILE" ] || return 1
    _pid=$(cat "$DAEMON_PID_FILE" 2>/dev/null)
    [ -n "$_pid" ] || return 1
    [ -d "/proc/$_pid" ] || return 1
    return 0
}

detect_wan_table() {
    _tbl=$(ip route show table all 2>/dev/null \
        | grep '^default' \
        | grep -v "dev dummy" \
        | grep -v "dev lo" \
        | grep -v "dev ${WG_IFACE}" \
        | grep -v "table ${WG_TABLE}" \
        | head -n 1 \
        | awk '{ for (i=1;i<=NF;i++) if ($i=="table") { print $(i+1); exit } }')
    if [ -z "$_tbl" ]; then
        _tbl=$(ip route show table all 2>/dev/null \
            | grep '^default' \
            | grep -v "dev dummy" \
            | grep -v "dev lo" \
            | grep -v "dev ${WG_IFACE}" \
            | grep -v "table ${WG_TABLE}" \
            | head -n 1 \
            | awk '{ for (i=1;i<=NF;i++) if ($i=="dev") { print $(i+1); exit } }')
    fi
    [ -z "$_tbl" ] && _tbl="sipa_eth0"
    echo "$_tbl"
}

detect_lan_iface() {
    if ip link show dev br0 >/dev/null 2>&1; then
        echo "br0"
        return 0
    fi
    _lan=$(ip -4 addr show 2>/dev/null | awk '
        /^[0-9]+:/ { split($2, a, ":"); iface = a[1] }
        /inet 192\.168\./ {
            if (iface !~ /^(lo|rmnet|sipa|dummy|wg|tun|tailscale)/) {
                print iface; exit
            }
        }
    ')
    if [ -z "$_lan" ]; then
        for _cand in ap0 wlan1 swlan0 rndis0 usb0; do
            if ip link show dev "$_cand" >/dev/null 2>&1; then
                _lan="$_cand"
                break
            fi
        done
    fi
    echo "$_lan"
}

detect_lan_cidrs() {
    _lan=$(detect_lan_iface)
    _cidrs=""
    if [ -n "$_lan" ]; then
        _cidrs=$(ip -4 route show dev "$_lan" proto kernel scope link 2>/dev/null | awk '{print $1}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$')
    fi
    if [ -z "$_cidrs" ]; then
        _cidrs="192.168.0.0/24"
    fi
    echo "$_cidrs"
}

read_sfp_state() {
    if [ -r /proc/net/sfp/enable ]; then
        awk '{print $1}' /proc/net/sfp/enable 2>/dev/null
    else
        echo "unsupported"
    fi
}

toggle_sfp() {
    _val="$1"
    if [ ! -w /proc/net/sfp/enable ]; then
        echo "当前设备不支持 /proc/net/sfp/enable"
        return 1
    fi
    if [ "$_val" = "0" ] || [ "$_val" = "1" ]; then
        echo "$_val" > /proc/net/sfp/enable
        log_msg "SFP 硬件转发已设置为 $_val"
        echo "SFP 硬件转发已设置为 $_val"
        return 0
    fi
    echo "参数错误，请传 0 或 1"
    return 1
}

clear_priority_rules() {
    _prio="$1"
    _guard=0
    while ip rule show priority "$_prio" 2>/dev/null | grep -q "^${_prio}:"; do
        ip rule del priority "$_prio" 2>/dev/null || break
        _guard=$((_guard + 1))
        [ "$_guard" -ge 64 ] && break
    done
    _guard=0
    while ip -6 rule show priority "$_prio" 2>/dev/null | grep -q "^${_prio}:"; do
        ip -6 rule del priority "$_prio" 2>/dev/null || break
        _guard=$((_guard + 1))
        [ "$_guard" -ge 64 ] && break
    done
}

clear_routing_rules() {
    clear_priority_rules "$PRIO_IIF"
    clear_priority_rules "$PRIO_LAN"
    clear_priority_rules "$PRIO_SUBNET"
    clear_priority_rules "$PRIO_FWMARK"
    clear_priority_rules "$PRIO_FWMARK_GUARD"
    clear_priority_rules "$PRIO_DEFAULT"
    ip route flush table "$WG_TABLE" 2>/dev/null
    ip -6 route flush table "$WG_TABLE" 2>/dev/null
    rm -f "$WAN_TABLE_FLAG"
}

clear_firewall_chains() {
    # IPv4
    iptables -w -D FORWARD -j WG_HOTSPOT 2>/dev/null
    iptables -w -F WG_HOTSPOT 2>/dev/null
    iptables -w -X WG_HOTSPOT 2>/dev/null

    iptables -w -t nat -D POSTROUTING -j WG_NAT 2>/dev/null
    iptables -w -t nat -F WG_NAT 2>/dev/null
    iptables -w -t nat -X WG_NAT 2>/dev/null

    iptables -w -t nat -D PREROUTING -j WG_DNS 2>/dev/null
    iptables -w -t nat -F WG_DNS 2>/dev/null
    iptables -w -t nat -X WG_DNS 2>/dev/null

    iptables -w -t mangle -D FORWARD -j WG_MSS 2>/dev/null
    iptables -w -t mangle -F WG_MSS 2>/dev/null
    iptables -w -t mangle -X WG_MSS 2>/dev/null

    iptables -w -D INPUT -j WG_INPUT 2>/dev/null
    iptables -w -F WG_INPUT 2>/dev/null
    iptables -w -X WG_INPUT 2>/dev/null

    # IPv6
    ip6tables -w -D FORWARD -j WG_HOTSPOT 2>/dev/null
    ip6tables -w -F WG_HOTSPOT 2>/dev/null
    ip6tables -w -X WG_HOTSPOT 2>/dev/null

    ip6tables -w -D INPUT -j WG_DNS6 2>/dev/null
    ip6tables -w -D FORWARD -j WG_DNS6 2>/dev/null
    ip6tables -w -F WG_DNS6 2>/dev/null
    ip6tables -w -X WG_DNS6 2>/dev/null

    ip6tables -w -t nat -D POSTROUTING -j WG_NAT 2>/dev/null
    ip6tables -w -t nat -F WG_NAT 2>/dev/null
    ip6tables -w -t nat -X WG_NAT 2>/dev/null

    ip6tables -w -t mangle -D FORWARD -j WG_MSS 2>/dev/null
    ip6tables -w -t mangle -F WG_MSS 2>/dev/null
    ip6tables -w -t mangle -X WG_MSS 2>/dev/null

    ip6tables -w -D INPUT -j WG_INPUT 2>/dev/null
    ip6tables -w -F WG_INPUT 2>/dev/null
    ip6tables -w -X WG_INPUT 2>/dev/null

    rm -f "$INBOUND_PORT_FLAG"
}

apply_inbound_port_rules() {
    _port="$1"
    iptables -w -D INPUT -j WG_INPUT 2>/dev/null
    iptables -w -F WG_INPUT 2>/dev/null
    iptables -w -X WG_INPUT 2>/dev/null
    ip6tables -w -D INPUT -j WG_INPUT 2>/dev/null
    ip6tables -w -F WG_INPUT 2>/dev/null
    ip6tables -w -X WG_INPUT 2>/dev/null

    if [ "$ALLOW_INBOUND_PORT" = "true" ] && [ -n "$_port" ] && [ "$_port" -gt 0 ] 2>/dev/null; then
        iptables -w -N WG_INPUT 2>/dev/null
        iptables -w -F WG_INPUT
        iptables -w -A WG_INPUT -p udp --dport "$_port" -j ACCEPT
        iptables -w -I INPUT 1 -j WG_INPUT

        ip6tables -w -N WG_INPUT 2>/dev/null
        ip6tables -w -F WG_INPUT
        ip6tables -w -A WG_INPUT -p udp --dport "$_port" -j ACCEPT
        ip6tables -w -I INPUT 1 -j WG_INPUT

        echo "$_port" > "$INBOUND_PORT_FLAG"
        log_msg "已放行 UDP 入站监听端口 $_port (IPv4/IPv6)"
    fi
}

apply_hotspot_rules() {
    _mode="$1"  # 1=enable, 0=disable
    _dns_v4="$2"
    _block_v6_fwd="$3"

    # Clean previous hotspot chains first
    iptables -w -D FORWARD -j WG_HOTSPOT 2>/dev/null
    iptables -w -F WG_HOTSPOT 2>/dev/null
    iptables -w -X WG_HOTSPOT 2>/dev/null

    iptables -w -t nat -D POSTROUTING -j WG_NAT 2>/dev/null
    iptables -w -t nat -F WG_NAT 2>/dev/null
    iptables -w -t nat -X WG_NAT 2>/dev/null

    iptables -w -t nat -D PREROUTING -j WG_DNS 2>/dev/null
    iptables -w -t nat -F WG_DNS 2>/dev/null
    iptables -w -t nat -X WG_DNS 2>/dev/null

    iptables -w -t mangle -D FORWARD -j WG_MSS 2>/dev/null
    iptables -w -t mangle -F WG_MSS 2>/dev/null
    iptables -w -t mangle -X WG_MSS 2>/dev/null

    ip6tables -w -D FORWARD -j WG_HOTSPOT 2>/dev/null
    ip6tables -w -F WG_HOTSPOT 2>/dev/null
    ip6tables -w -X WG_HOTSPOT 2>/dev/null

    ip6tables -w -D INPUT -j WG_DNS6 2>/dev/null
    ip6tables -w -D FORWARD -j WG_DNS6 2>/dev/null
    ip6tables -w -F WG_DNS6 2>/dev/null
    ip6tables -w -X WG_DNS6 2>/dev/null

    ip6tables -w -t nat -D POSTROUTING -j WG_NAT 2>/dev/null
    ip6tables -w -t nat -F WG_NAT 2>/dev/null
    ip6tables -w -t nat -X WG_NAT 2>/dev/null

    ip6tables -w -t mangle -D FORWARD -j WG_MSS 2>/dev/null
    ip6tables -w -t mangle -F WG_MSS 2>/dev/null
    ip6tables -w -t mangle -X WG_MSS 2>/dev/null

    if [ "$_mode" != "1" ]; then
        log_msg "热点转发规则已关闭"
        return 0
    fi

    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null
    echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null

    _lan=$(detect_lan_iface)

    # IPv4 FORWARD + NAT + MSS clamping
    iptables -w -N WG_HOTSPOT 2>/dev/null
    iptables -w -F WG_HOTSPOT
    iptables -w -A WG_HOTSPOT -i "$WG_IFACE" -j ACCEPT
    iptables -w -A WG_HOTSPOT -o "$WG_IFACE" -j ACCEPT
    iptables -w -I FORWARD 1 -j WG_HOTSPOT

    if [ "$DISABLE_SNAT" != "true" ]; then
        iptables -w -t nat -N WG_NAT 2>/dev/null
        iptables -w -t nat -F WG_NAT
        iptables -w -t nat -A WG_NAT -o "$WG_IFACE" -j MASQUERADE
        iptables -w -t nat -I POSTROUTING 1 -j WG_NAT
    fi

    iptables -w -t mangle -N WG_MSS 2>/dev/null
    iptables -w -t mangle -F WG_MSS
    iptables -w -t mangle -A WG_MSS -o "$WG_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    iptables -w -t mangle -A WG_MSS -i "$WG_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    iptables -w -t mangle -I FORWARD 1 -j WG_MSS

    # Optional Hotspot DNS DNAT to first WireGuard IPv4 DNS (+ reject IPv6 DNS on LAN to prevent carrier DNS leak/pollution)
    if [ "$HOTSPOT_DNS_REDIRECT" = "true" ] && [ -n "$_dns_v4" ]; then
        _first_dns=$(echo "$_dns_v4" | awk '{print $1}')
        if [ -n "$_lan" ] && [ -n "$_first_dns" ]; then
            iptables -w -t nat -N WG_DNS 2>/dev/null
            iptables -w -t nat -F WG_DNS
            iptables -w -t nat -A WG_DNS -i "$_lan" -p udp --dport 53 -j DNAT --to-destination "${_first_dns}:53"
            iptables -w -t nat -A WG_DNS -i "$_lan" -p tcp --dport 53 -j DNAT --to-destination "${_first_dns}:53"
            iptables -w -t nat -I PREROUTING 1 -j WG_DNS

            ip6tables -w -N WG_DNS6 2>/dev/null
            ip6tables -w -F WG_DNS6 2>/dev/null
            ip6tables -w -A WG_DNS6 -i "$_lan" -p tcp --dport 53 -j REJECT --reject-with tcp-reset 2>/dev/null || \
                ip6tables -w -A WG_DNS6 -i "$_lan" -p tcp --dport 53 -j REJECT 2>/dev/null
            ip6tables -w -A WG_DNS6 -i "$_lan" -p udp --dport 53 -j REJECT 2>/dev/null
            ip6tables -w -I INPUT 1 -j WG_DNS6 2>/dev/null
            ip6tables -w -I FORWARD 1 -j WG_DNS6 2>/dev/null
            log_msg "已启用热点 DNS 重定向: $_lan:53 -> ${_first_dns}:53 (并拦截热点 IPv6 DNS 防泄露)"
        fi
    fi

    # IPv6 FORWARD + MSS clamping (+ block hotspot IPv6 cellular bypass in pure IPv4 global proxy mode)
    ip6tables -w -N WG_HOTSPOT 2>/dev/null
    ip6tables -w -F WG_HOTSPOT 2>/dev/null
    ip6tables -w -A WG_HOTSPOT -i "$WG_IFACE" -j ACCEPT 2>/dev/null
    ip6tables -w -A WG_HOTSPOT -o "$WG_IFACE" -j ACCEPT 2>/dev/null
    if [ "$_block_v6_fwd" = "1" ] && [ -n "$_lan" ]; then
        ip6tables -w -A WG_HOTSPOT -i "$_lan" ! -o "$_lan" -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
        ip6tables -w -A WG_HOTSPOT -i "$_lan" ! -o "$_lan" -j REJECT 2>/dev/null
        log_msg "已启用全局模式热点 IPv6 防绕行保护 ($_lan -> WAN REJECT 快速回退 IPv4)"
    fi
    ip6tables -w -I FORWARD 1 -j WG_HOTSPOT 2>/dev/null

    ip6tables -w -t mangle -N WG_MSS 2>/dev/null
    ip6tables -w -t mangle -F WG_MSS 2>/dev/null
    ip6tables -w -t mangle -A WG_MSS -o "$WG_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    ip6tables -w -t mangle -A WG_MSS -i "$WG_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    ip6tables -w -t mangle -I FORWARD 1 -j WG_MSS 2>/dev/null

    log_msg "热点转发规则已启用 (SNAT=$([ "$DISABLE_SNAT" = "true" ] && echo off || echo on), TCPMSS=on, BlockV6=${_block_v6_fwd:-0})"
}

stop_ddns_watch() {
    if [ -f "$WATCH_PID_FILE" ]; then
        _wpid=$(cat "$WATCH_PID_FILE" 2>/dev/null)
        if [ -n "$_wpid" ] && [ -d "/proc/$_wpid" ]; then
            kill "$_wpid" 2>/dev/null
        fi
        rm -f "$WATCH_PID_FILE"
    fi
}

start_ddns_watch() {
    stop_ddns_watch
    [ "$DDNS_WATCH" = "true" ] || return 0
    if command -v setsid >/dev/null 2>&1; then
        setsid "$0" __ddns_watch </dev/null >/dev/null 2>&1 &
    else
        nohup "$0" __ddns_watch </dev/null >/dev/null 2>&1 &
    fi
    echo "$!" > "$WATCH_PID_FILE"
    log_msg "基站漫游自愈与 DDNS 保活守护已启动 (PID=$!, interval=${DDNS_INTERVAL}s, stale=${DDNS_STALE_SEC}s)"
}

get_wan_signature() {
    _wt="$1"
    [ -z "$_wt" ] && _wt=$(detect_wan_table)
    _v4=$(ip -4 addr show 2>/dev/null | awk '/^[0-9]+:/ {split($2,a,":"); ifc=a[1]} /inet / {if (ifc !~ /^(lo|br|wlan|ap|rndis|usb|wg|tun|dummy)/) print ifc":"$2}' | sort | tr '\n' ',')
    _v6=$(ip -6 addr show scope global 2>/dev/null | awk '/^[0-9]+:/ {split($2,a,":"); ifc=a[1]} /inet6 / {if (ifc !~ /^(lo|br|wlan|ap|rndis|usb|wg|tun|dummy)/) print ifc":"$2}' | sort | tr '\n' ',')
    echo "${_wt}|${_v4}|${_v6}"
}

run_ddns_watch_loop() {
    _conf=$(get_active_conf)
    _mode=$(cat "$ACTIVE_MODE_FILE" 2>/dev/null)
    _prev_wan=$(cat "$WAN_TABLE_FLAG" 2>/dev/null)
    [ -z "$_prev_wan" ] && _prev_wan=$(detect_wan_table)
    _prev_sig=$(get_wan_signature "$_prev_wan")

    while is_iface_up; do
        sleep "${DDNS_INTERVAL:-25}"
        is_iface_up || break

        # 1. Self-heal Unisoc SFP if modem/system re-enabled it during handover
        if [ "$DISABLE_SFP_ON_START" = "true" ] && [ -w /proc/net/sfp/enable ]; then
            if [ "$(read_sfp_state)" = "1" ]; then
                echo 0 > /proc/net/sfp/enable 2>/dev/null
                log_msg "自愈守护: 检测到硬件转发被系统重新开启，已自动置回 SFP=0"
            fi
        fi

        # 2. Detect cellular WAN table switch (e.g. sipa_eth0 <-> sipa_eth1) & IP re-registration
        _cur_wan=$(detect_wan_table)
        _force_flag=""
        if [ -n "$_cur_wan" ] && [ "$_cur_wan" != "$_prev_wan" ]; then
            clear_priority_rules "$PRIO_FWMARK"
            ip rule add fwmark "$WG_FWMARK" lookup "$_cur_wan" priority "$PRIO_FWMARK" 2>/dev/null
            ip -6 rule add fwmark "$WG_FWMARK" lookup "$_cur_wan" priority "$PRIO_FWMARK" 2>/dev/null
            echo "$_cur_wan" > "$WAN_TABLE_FLAG"
            log_msg "自愈守护: 蜂窝 WAN 路由表切换 ($_prev_wan -> $_cur_wan)，已自动同步策略路由"
            _prev_wan="$_cur_wan"
            _force_flag="--force"
        fi

        _cur_sig=$(get_wan_signature "$_cur_wan")
        if [ "$_cur_sig" != "$_prev_sig" ]; then
            case "$_cur_sig" in
                *"||")
                    # Signal lost inside tunnel (no cellular IP yet); record state and wait for re-attach
                    _prev_sig="$_cur_sig"
                    continue
                    ;;
                *)
                    log_msg "自愈守护: 检测到基站重拨/蜂窝IP变更 ($_cur_sig)，立即重绑端口并恢复握手"
                    _prev_sig="$_cur_sig"
                    _force_flag="--force"
                    ;;
            esac
        fi

        # 3. Ensure WG_HOTSPOT stays at top of FORWARD if Android netd touched tethering chains
        if [ -f "$AP_ACCESS_FLAG" ]; then
            if ! iptables -w -S FORWARD 1 2>/dev/null | grep -q 'WG_HOTSPOT'; then
                toggle_hotspot 1 >/dev/null 2>&1
                log_msg "自愈守护: 检测到转发链顺序变动，已自动恢复热点转发规则"
            fi
        fi

        # 4. Refresh endpoint & rebind client UDP socket if WAN changed or handshake went stale
        if [ "$_mode" = "userspace" ] && [ -S "$UAPI_SOCK" ]; then
            _out=$("$BIN" refresh-endpoints --iface "$WG_IFACE" --conf "$_conf" --uapi "$UAPI_SOCK" --fwmark "$WG_FWMARK" --stale-sec "${DDNS_STALE_SEC:-150}" $_force_flag 2>&1)
        else
            _out=$("$BIN" refresh-endpoints --iface "$WG_IFACE" --conf "$_conf" --fwmark "$WG_FWMARK" --stale-sec "${DDNS_STALE_SEC:-150}" $_force_flag 2>&1)
        fi
        case "$_out" in
            *"updated peer"*|*"失败"*)
                log_msg "$_out"
                ;;
        esac
    done
    rm -f "$WATCH_PID_FILE"
}

start() {
    if [ ! -x "$BIN" ]; then
        echo "错误: 未找到可执行程序 $BIN"
        return 1
    fi

    _conf=$(get_active_conf)
    if [ ! -f "$_conf" ]; then
        echo "错误: 配置文件不存在: $_conf"
        return 1
    fi
    chmod 600 "$_conf" 2>/dev/null
    sed -i 's/\r$//' "$_conf" 2>/dev/null

    # Clean any stale state before starting
    if is_iface_up || is_daemon_running; then
        stop >/dev/null 2>&1
        sleep 1
    fi

    log_msg "========== 开始启动 WireGuard (配置: $(get_active_profile), 模式偏好: $WG_MODE) =========="

    # Parse & validate config via wg-ufi
    _parsed=$("$BIN" parse-conf --conf "$_conf" --sh 2>&1)
    if [ $? -ne 0 ]; then
        log_msg "配置校验失败: $_parsed"
        echo "配置校验失败: $_parsed"
        return 1
    fi
    eval "$_parsed"

    # Decide MTU
    _use_mtu="$DEFAULT_MTU"
    [ -n "$CONF_MTU" ] && [ "$CONF_MTU" -gt 0 ] 2>/dev/null && _use_mtu="$CONF_MTU"
    [ -z "$_use_mtu" ] && _use_mtu="1280"

    # Decide effective FwMark & Table (config overrides settings.conf when explicitly specified)
    _eff_fwmark="$WG_FWMARK"
    [ -n "$CONF_FWMARK" ] && [ "$CONF_FWMARK" -gt 0 ] 2>/dev/null && _eff_fwmark="$CONF_FWMARK"
    _eff_table="$WG_TABLE"
    if [ -n "$CONF_TABLE" ] && [ "$CONF_TABLE" != "auto" ] && [ "$CONF_TABLE" != "off" ]; then
        _eff_table="$CONF_TABLE"
    fi

    # Handle Unisoc hardware fast path (SFP)
    if [ "$DISABLE_SFP_ON_START" = "true" ] && [ -w /proc/net/sfp/enable ]; then
        _cur_sfp=$(read_sfp_state)
        if [ "$_cur_sfp" = "1" ]; then
            echo "1" > "$SFP_PREV_FLAG"
            echo 0 > /proc/net/sfp/enable
            log_msg "已自动关闭展锐硬件转发 (/proc/net/sfp/enable: 1 -> 0)"
        else
            rm -f "$SFP_PREV_FLAG"
        fi
    fi

    # Create interface (kernel first when auto, fallback to userspace wireguard-go)
    _actual_mode=""
    if [ "$WG_MODE" = "kernel" ] || [ "$WG_MODE" = "auto" ]; then
        _link_err=$("$BIN" link-create --iface "$WG_IFACE" 2>&1)
        if [ $? -eq 0 ] && is_iface_up; then
            _actual_mode="kernel"
            log_msg "已创建内核态 WireGuard 接口 $WG_IFACE"
        else
            log_msg "内核态接口创建失败 ($_link_err)"
            if [ "$WG_MODE" = "kernel" ]; then
                echo "内核态创建失败: $_link_err"
                return 1
            fi
        fi
    fi

    if [ -z "$_actual_mode" ]; then
        log_msg "回退至用户态 wireguard-go 模式 (UAPI: $UAPI_SOCK)"
        rm -f "$UAPI_SOCK"
        if command -v setsid >/dev/null 2>&1; then
            setsid "$BIN" daemon --iface "$WG_IFACE" --uapi "$UAPI_SOCK" --mtu "$_use_mtu" >> "$LOG_FILE" 2>&1 </dev/null &
        else
            nohup "$BIN" daemon --iface "$WG_IFACE" --uapi "$UAPI_SOCK" --mtu "$_use_mtu" >> "$LOG_FILE" 2>&1 </dev/null &
        fi
        echo "$!" > "$DAEMON_PID_FILE"
        _w=0
        while [ $_w -lt 50 ]; do
            if [ -S "$UAPI_SOCK" ] && is_iface_up; then
                break
            fi
            sleep 0.1
            _w=$((_w + 1))
        done
        if ! [ -S "$UAPI_SOCK" ] || ! is_iface_up; then
            log_msg "用户态 wireguard-go 启动超时"
            stop >/dev/null 2>&1
            echo "用户态 wireguard-go 启动超时，请查看日志"
            return 1
        fi
        _actual_mode="userspace"
        log_msg "用户态 WireGuard 接口 $WG_IFACE 已就绪 (PID=$(cat "$DAEMON_PID_FILE"))"
    fi
    echo "$_actual_mode" > "$ACTIVE_MODE_FILE"

    # Configure IP addresses and MTU
    for _a4 in $CONF_ADDRS_V4; do
        ip -4 addr replace "$_a4" dev "$WG_IFACE" 2>/dev/null || ip -4 addr add "$_a4" dev "$WG_IFACE" 2>/dev/null
    done
    for _a6 in $CONF_ADDRS_V6; do
        ip -6 addr replace "$_a6" dev "$WG_IFACE" 2>/dev/null || ip -6 addr add "$_a6" dev "$WG_IFACE" 2>/dev/null
    done
    ip link set dev "$WG_IFACE" mtu "$_use_mtu" up

    # Pre-install base policy rules BEFORE wg-ufi apply so SO_MARK DNS queries exit cellular WAN cleanly
    _wan_tbl=""
    if [ "$CONF_TABLE" != "off" ]; then
        clear_routing_rules
        _wan_tbl=$(detect_wan_table)
        echo "$_wan_tbl" > "$WAN_TABLE_FLAG"

        # 1. Anti-hijack return rule from wg0 -> main (reaches br0 LAN clients)
        ip rule add iif "$WG_IFACE" lookup main priority "$PRIO_IIF" 2>/dev/null
        ip -6 rule add iif "$WG_IFACE" lookup main priority "$PRIO_IIF" 2>/dev/null

        # 2. Protect LAN subnets (br0 192.168.0.0/24 etc.) so UFI-TOOLS :2333 is NEVER locked out
        for _lan_cidr in $(detect_lan_cidrs); do
            ip rule add to "$_lan_cidr" lookup main priority "$PRIO_LAN" 2>/dev/null
        done

        # 3. Route WireGuard encrypted outer UDP packets & SO_MARK DDNS queries directly to cellular WAN table
        if [ "$CONF_FWMARK_OFF" != "1" ] && [ -n "$_eff_fwmark" ] && [ "$_eff_fwmark" -gt 0 ] 2>/dev/null; then
            ip rule add fwmark "$_eff_fwmark" lookup "$_wan_tbl" priority "$PRIO_FWMARK" 2>/dev/null
            ip rule add fwmark "$_eff_fwmark" unreachable priority "$PRIO_FWMARK_GUARD" 2>/dev/null
            ip -6 rule add fwmark "$_eff_fwmark" lookup "$_wan_tbl" priority "$PRIO_FWMARK" 2>/dev/null
            ip -6 rule add fwmark "$_eff_fwmark" unreachable priority "$PRIO_FWMARK_GUARD" 2>/dev/null
            log_msg "策略路由: fwmark $_eff_fwmark -> table $_wan_tbl (prio $PRIO_FWMARK, guard $PRIO_FWMARK_GUARD)"
        fi
    fi

    # Apply WireGuard cryptographic config & peers
    if [ "$_actual_mode" = "userspace" ]; then
        _apply_out=$("$BIN" apply --iface "$WG_IFACE" --conf "$_conf" --uapi "$UAPI_SOCK" --fwmark "$_eff_fwmark" 2>&1)
    else
        _apply_out=$("$BIN" apply --iface "$WG_IFACE" --conf "$_conf" --fwmark "$_eff_fwmark" 2>&1)
    fi
    if [ $? -ne 0 ]; then
        log_msg "下发 WireGuard 配置失败: $_apply_out"
        stop >/dev/null 2>&1
        echo "下发配置失败: $_apply_out"
        return 1
    fi
    log_msg "配置下发成功: $_apply_out"

    # 4. Populate route table & rules for AllowedIPs (unless Table = off)
    _active_v6_default="0"
    if [ "$CONF_TABLE" != "off" ]; then
        if [ "$CONF_HAS_DEFAULT_V4" = "1" ]; then
            ip -4 route replace default dev "$WG_IFACE" table "$_eff_table" 2>/dev/null
            ip -4 rule add from all lookup "$_eff_table" priority "$PRIO_DEFAULT" 2>/dev/null
            log_msg "已启用 IPv4 全局出口路由 (table $_eff_table, prio $PRIO_DEFAULT, LAN 已保护)"
        else
            for _c4 in $CONF_ALLOWED_V4; do
                ip -4 route replace "$_c4" dev "$WG_IFACE" table "$_eff_table" 2>/dev/null
                ip -4 rule add to "$_c4" lookup "$_eff_table" priority "$PRIO_SUBNET" 2>/dev/null
            done
            if [ "$HOTSPOT_DNS_REDIRECT" = "true" ] && [ -n "$CONF_DNS_V4" ]; then
                _first_dns=$(echo "$CONF_DNS_V4" | awk '{print $1}')
                if [ -n "$_first_dns" ]; then
                    ip -4 route replace "${_first_dns}/32" dev "$WG_IFACE" table "$_eff_table" 2>/dev/null
                    ip -4 rule add to "${_first_dns}/32" lookup "$_eff_table" priority "$PRIO_SUBNET" 2>/dev/null
                fi
            fi
            [ -n "$CONF_ALLOWED_V4" ] && log_msg "已配置 IPv4 子网路由: $CONF_ALLOWED_V4"
        fi

        if [ "$CONF_HAS_DEFAULT_V6" = "1" ] && [ -n "$CONF_ADDRS_V6" ] && [ "$IPV6_DEFAULT_ROUTE" = "true" ]; then
            _active_v6_default="1"
            ip -6 route replace default dev "$WG_IFACE" table "$_eff_table" 2>/dev/null
            ip -6 rule add from all lookup "$_eff_table" priority "$PRIO_DEFAULT" 2>/dev/null
            log_msg "已启用 IPv6 全局出口路由 (table $_eff_table, prio $PRIO_DEFAULT)"
        else
            if [ "$CONF_HAS_DEFAULT_V6" = "1" ]; then
                log_msg "已跳过 ::/0 隧道默认路由 (纯 IPv4 隧道或未开启 IPV6_DEFAULT_ROUTE，避免黑洞卡顿)"
            fi
            for _c6 in $CONF_ALLOWED_V6; do
                [ "$_c6" = "::/0" ] && continue
                ip -6 route replace "$_c6" dev "$WG_IFACE" table "$_eff_table" 2>/dev/null
                ip -6 rule add to "$_c6" lookup "$_eff_table" priority "$PRIO_SUBNET" 2>/dev/null
            done
        fi

        ip route flush cache 2>/dev/null
    else
        log_msg "配置指定 Table=off，跳过自动路由配置"
    fi

    # 5. Server inbound UDP port allow rule (if ListenPort set)
    apply_inbound_port_rules "$CONF_LISTEN_PORT"

    # 6. Hotspot forwarding (if enabled)
    if [ -f "$AP_ACCESS_FLAG" ]; then
        _block_v6_fwd="0"
        if [ "$BLOCK_HOTSPOT_IPV6" = "true" ] && [ "$CONF_HAS_DEFAULT_V4" = "1" ] && [ "$_active_v6_default" != "1" ]; then
            _block_v6_fwd="1"
        fi
        apply_hotspot_rules 1 "$CONF_DNS_V4" "$_block_v6_fwd"
    fi

    # 7. Start mobility self-healing & DDNS endpoint watcher when peers exist
    if [ "${CONF_PEER_COUNT:-0}" -gt 0 ] 2>/dev/null; then
        start_ddns_watch
    fi

    log_msg "WireGuard 启动完成 (模式: $_actual_mode, 接口: $WG_IFACE, MTU: $_use_mtu)"
    echo "WireGuard 启动成功 (模式: $_actual_mode, 接口: $WG_IFACE, MTU: $_use_mtu)"
}

stop() {
    log_msg "正在停止 WireGuard ($WG_IFACE)..."
    stop_ddns_watch
    clear_firewall_chains
    clear_routing_rules

    if is_daemon_running; then
        _pid=$(cat "$DAEMON_PID_FILE" 2>/dev/null)
        kill "$_pid" 2>/dev/null
        sleep 0.5
        [ -d "/proc/$_pid" ] && kill -9 "$_pid" 2>/dev/null
        rm -f "$DAEMON_PID_FILE"
    fi
    rm -f "$UAPI_SOCK"

    if is_iface_up; then
        "$BIN" link-delete --iface "$WG_IFACE" 2>/dev/null || ip link del dev "$WG_IFACE" 2>/dev/null
    fi
    rm -f "$ACTIVE_MODE_FILE"

    # Only restore SFP if we ourselves turned it off during start
    if [ -f "$SFP_PREV_FLAG" ]; then
        _prev=$(cat "$SFP_PREV_FLAG" 2>/dev/null)
        if [ "$_prev" = "1" ] && [ -w /proc/net/sfp/enable ]; then
            echo 1 > /proc/net/sfp/enable
            log_msg "已恢复展锐硬件转发 (/proc/net/sfp/enable=1)"
        fi
        rm -f "$SFP_PREV_FLAG"
    fi

    ip route flush cache 2>/dev/null
    log_msg "WireGuard 已停止，所有路由与防火墙规则已清理"
    echo "WireGuard 已停止"
}

restart() {
    stop
    sleep 1
    start
}

toggle_hotspot() {
    _mode="$1"
    if [ "$_mode" = "1" ]; then
        touch "$AP_ACCESS_FLAG"
        if is_iface_up; then
            _conf=$(get_active_conf)
            _dns_v4=""
            _block_v6_fwd="0"
            if [ -f "$_conf" ]; then
                _parsed=$("$BIN" parse-conf --conf "$_conf" --sh 2>/dev/null)
                if [ $? -eq 0 ]; then
                    eval "$_parsed"
                    _dns_v4="$CONF_DNS_V4"
                    _v6_def="0"
                    [ "$CONF_HAS_DEFAULT_V6" = "1" ] && [ -n "$CONF_ADDRS_V6" ] && [ "$IPV6_DEFAULT_ROUTE" = "true" ] && _v6_def="1"
                    [ "$BLOCK_HOTSPOT_IPV6" = "true" ] && [ "$CONF_HAS_DEFAULT_V4" = "1" ] && [ "$_v6_def" != "1" ] && _block_v6_fwd="1"
                fi
            fi
            apply_hotspot_rules 1 "$_dns_v4" "$_block_v6_fwd"
            echo "已开启热点转发（已立即生效）"
        else
            echo "已开启热点转发（将在 WireGuard 启动时生效）"
        fi
    else
        rm -f "$AP_ACCESS_FLAG"
        apply_hotspot_rules 0 "" "0"
        echo "已关闭热点转发"
    fi
}

status_json() {
    _wg_json='{"running":false,"mode":"stopped","iface":"'"$WG_IFACE"'","addresses":[],"peers":[]}'
    if [ -x "$BIN" ]; then
        if [ -S "$UAPI_SOCK" ]; then
            _wg_json=$("$BIN" status --iface "$WG_IFACE" --uapi "$UAPI_SOCK" 2>/dev/null)
        else
            _wg_json=$("$BIN" status --iface "$WG_IFACE" 2>/dev/null)
        fi
        [ -z "$_wg_json" ] && _wg_json='{"running":false,"mode":"stopped","iface":"'"$WG_IFACE"'","addresses":[],"peers":[]}'
    fi

    _boot=false
    grep -q '/data/kano_wireguard/service.sh start' "$BOOT_SH" 2>/dev/null && _boot=true
    _ap=false
    [ -f "$AP_ACCESS_FLAG" ] && _ap=true
    _sfp=$(read_sfp_state)
    _prof=$(get_active_profile)
    _wan=$(detect_wan_table)
    _lan=$(detect_lan_iface)
    _watch=false
    if [ -f "$WATCH_PID_FILE" ]; then
        _wp=$(cat "$WATCH_PID_FILE" 2>/dev/null)
        [ -n "$_wp" ] && [ -d "/proc/$_wp" ] && _watch=true
    fi
    _probe='{}'
    [ -x "$BIN" ] && _probe=$("$BIN" probe 2>/dev/null || echo '{}')

    printf '{"wg":%s,"probe":%s,"meta":{"active_profile":"%s","boot_enabled":%s,"hotspot_enabled":%s,"sfp_state":"%s","wan_table":"%s","lan_iface":"%s","ddns_watch_running":%s,"wg_mode":"%s","default_mtu":"%s","disable_sfp_on_start":%s,"disable_snat":%s,"hotspot_dns_redirect":%s,"ipv6_default_route":%s,"block_hotspot_ipv6":%s,"allow_inbound_port":%s,"ddns_watch":%s,"ddns_interval":"%s"}}\n' \
        "$_wg_json" \
        "$_probe" \
        "$_prof" \
        "$_boot" \
        "$_ap" \
        "$_sfp" \
        "$_wan" \
        "$_lan" \
        "$_watch" \
        "$WG_MODE" \
        "$DEFAULT_MTU" \
        "$([ "$DISABLE_SFP_ON_START" = "true" ] && echo true || echo false)" \
        "$([ "$DISABLE_SNAT" = "true" ] && echo true || echo false)" \
        "$([ "$HOTSPOT_DNS_REDIRECT" = "true" ] && echo true || echo false)" \
        "$([ "$IPV6_DEFAULT_ROUTE" = "true" ] && echo true || echo false)" \
        "$([ "$BLOCK_HOTSPOT_IPV6" = "true" ] && echo true || echo false)" \
        "$([ "$ALLOW_INBOUND_PORT" = "true" ] && echo true || echo false)" \
        "$([ "$DDNS_WATCH" = "true" ] && echo true || echo false)" \
        "$DDNS_INTERVAL"
}

list_profiles() {
    _active=$(get_active_profile)
    _first=1
    printf '{"active":"%s","profiles":[' "$_active"
    for _f in "$CONF_DIR"/*.conf; do
        [ -f "$_f" ] || continue
        _name=$(basename "$_f" .conf)
        if [ "$_first" = "0" ]; then
            printf ','
        fi
        printf '"%s"' "$_name"
        _first=0
    done
    printf ']}\n'
}

switch_profile() {
    _name=$(sanitize_profile_name "$1")
    if [ -z "$_name" ]; then
        echo "错误: 配置名称非法（仅支持字母、数字、下划线和短横线）"
        return 1
    fi
    if [ ! -f "$CONF_DIR/${_name}.conf" ]; then
        echo "错误: 配置文件 ${_name}.conf 不存在"
        return 1
    fi
    echo "$_name" > "$ACTIVE_PROFILE_FILE"
    log_msg "已切换当前配置为: $_name"
    echo "已切换为 $_name"
}

delete_profile() {
    _name=$(sanitize_profile_name "$1")
    if [ -z "$_name" ] || [ "$_name" = "wg0" ]; then
        echo "错误: 不允许删除默认配置 wg0"
        return 1
    fi
    rm -f "$CONF_DIR/${_name}.conf"
    if [ "$(get_active_profile)" = "$_name" ]; then
        echo "wg0" > "$ACTIVE_PROFILE_FILE"
    fi
    log_msg "已删除配置: $_name"
    echo "已删除配置 $_name"
}

write_default_settings() {
    cat > "$SETTINGS_FILE" <<'EOF'
# UFI-TOOLS WireGuard 插件运行设置
WG_MODE="auto"
WG_IFACE="wg0"
DEFAULT_MTU="1280"
WG_TABLE="51820"
WG_FWMARK="51820"
DISABLE_SFP_ON_START="true"
DISABLE_SNAT="false"
HOTSPOT_DNS_REDIRECT="true"
IPV6_DEFAULT_ROUTE="false"
BLOCK_HOTSPOT_IPV6="true"
ALLOW_INBOUND_PORT="true"
DDNS_WATCH="true"
DDNS_INTERVAL="25"
DDNS_STALE_SEC="150"
EOF
    chmod 644 "$SETTINGS_FILE" 2>/dev/null
}

reset_defaults() {
    stop >/dev/null 2>&1
    rm -f "$AP_ACCESS_FLAG" "$SFP_PREV_FLAG" "$WAN_TABLE_FLAG" "$INBOUND_PORT_FLAG"
    if [ -f "$BOOT_SH" ]; then
        sed -i '/kano_wireguard/d' "$BOOT_SH" 2>/dev/null
    fi
    if [ -f "$CONF_DIR/wg0.conf" ]; then
        echo "wg0" > "$ACTIVE_PROFILE_FILE"
    fi
    write_default_settings
    . "$SETTINGS_FILE"
    if [ -w /proc/net/sfp/enable ]; then
        echo 1 > /proc/net/sfp/enable 2>/dev/null
    fi
    log_msg "已恢复默认设置 (停止隧道、清理规则、关闭自启与热点转发、恢复 SFP=1、重置 settings.conf；保留 wg0.conf)"
    echo "已恢复默认设置（wg0.conf 节点配置已保留）"
}

diag() {
    echo "=== 1. 内核与二进制探测 ==="
    uname -a
    [ -x "$BIN" ] && "$BIN" probe
    echo "SFP(/proc/net/sfp/enable): $(read_sfp_state)"
    echo "WAN Table: $(detect_wan_table) | LAN Iface: $(detect_lan_iface) ($(detect_lan_cidrs))"
    echo ""
    echo "=== 2. WireGuard 接口状态 ==="
    ip addr show dev "$WG_IFACE" 2>&1 || echo "接口 $WG_IFACE 未启动"
    echo ""
    echo "=== 3. 策略路由 (ip rule) ==="
    ip rule show
    echo ""
    echo "=== 4. WireGuard 路由表 (table $WG_TABLE) ==="
    ip route show table "$WG_TABLE" 2>&1
    ip -6 route show table "$WG_TABLE" 2>&1
    echo ""
    echo "=== 5. 防火墙规则 (WG_*) ==="
    iptables -w -S WG_HOTSPOT 2>/dev/null || echo "WG_HOTSPOT(v4): 未启用"
    iptables -w -t nat -S WG_NAT 2>/dev/null || echo "WG_NAT(v4): 未启用"
    iptables -w -t nat -S WG_DNS 2>/dev/null || echo "WG_DNS(v4): 未启用"
    iptables -w -t mangle -S WG_MSS 2>/dev/null || echo "WG_MSS(v4): 未启用"
    iptables -w -S WG_INPUT 2>/dev/null || echo "WG_INPUT(v4): 未启用"
    ip6tables -w -S WG_HOTSPOT 2>/dev/null || echo "WG_HOTSPOT(v6): 未启用"
    ip6tables -w -S WG_DNS6 2>/dev/null || echo "WG_DNS6(v6): 未启用"
}

case "$1" in
    start)
        start
        ;;
    stop)
        stop
        ;;
    restart)
        restart
        ;;
    status_json)
        status_json
        ;;
    probe)
        "$BIN" probe --test-create
        ;;
    genkeypair)
        "$BIN" keypair
        ;;
    validate_conf)
        _target="$2"
        [ -z "$_target" ] && _target=$(get_active_conf)
        "$BIN" parse-conf --conf "$_target" --hide-keys=true
        ;;
    enable_ap_access)
        toggle_hotspot 1
        ;;
    disable_ap_access)
        toggle_hotspot 0
        ;;
    toggle_sfp)
        toggle_sfp "$2"
        ;;
    list_profiles)
        list_profiles
        ;;
    switch_profile)
        switch_profile "$2"
        ;;
    delete_profile)
        delete_profile "$2"
        ;;
    reset_defaults)
        reset_defaults
        ;;
    get_active_profile)
        get_active_profile
        ;;
    ping)
        _tgt="$2"
        if [ -z "$_tgt" ]; then
            echo "用法: $0 ping <IP或域名>"
            exit 1
        fi
        if is_iface_up; then
            ping -c 4 -W 3 -I "$WG_IFACE" "$_tgt" 2>&1 || ping -c 4 -W 3 "$_tgt" 2>&1
        else
            ping -c 4 -W 3 "$_tgt" 2>&1
        fi
        ;;
    diag)
        diag
        ;;
    __ddns_watch)
        run_ddns_watch_loop
        ;;
    *)
        echo "用法: $0 {start|stop|restart|status_json|probe|genkeypair|validate_conf|enable_ap_access|disable_ap_access|toggle_sfp|list_profiles|switch_profile|delete_profile|reset_defaults|ping|diag}"
        exit 1
        ;;
esac
