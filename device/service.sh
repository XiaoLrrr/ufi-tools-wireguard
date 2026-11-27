#!/system/bin/sh
# UFI-TOOLS WireGuard Service Controller (POSIX mksh compatible)
# Target: ZTE U30 Air / F50 (Unisoc T760 / Android 13 / UFI-TOOLS v4.1.x)

MODULE_DIR="/data/kano_wireguard"
BIN_DIR="$MODULE_DIR/bin"
CONF_DIR="$MODULE_DIR/conf"
PROFILES_DIR="$CONF_DIR/profiles"
FLAG_DIR="$MODULE_DIR/flag"
RUN_DIR="$MODULE_DIR/run"
WG_BIN="$BIN_DIR/wg-ufi"
SETTINGS_FILE="$MODULE_DIR/settings.conf"
LOG_FILE="$MODULE_DIR/wireguard.log"
BOOT_FILE="/sdcard/ufi_tools_boot.sh"

IFACE="wg0"
WG_TABLE="51820"
WG_FWMARK="0xca6c"

PRIO_IIF="100"
PRIO_LAN="1040"
PRIO_SUBNET="1048"
PRIO_FWMARK="5240"
PRIO_FWMARK_GUARD="5241"
PRIO_GLOBAL="5250"

AP_ACCESS_FLAG="$FLAG_DIR/enableHotspotAccess"
WAN_TABLE_FLAG="$FLAG_DIR/wan_table"
SFP_PREV_FLAG="$FLAG_DIR/sfp_prev"
ACTIVE_PROFILE_FLAG="$FLAG_DIR/active_profile"
LISTEN_PORT_FLAG="$FLAG_DIR/listen_port_rule"
MODE_FLAG="$RUN_DIR/active_mode"
UAPI_SOCK="$RUN_DIR/${IFACE}.sock"
DAEMON_PID="$RUN_DIR/${IFACE}.pid"
WATCH_PID="$RUN_DIR/watch.pid"

export PATH="/system/bin:/system/xbin:$PATH"

mkdir -p "$BIN_DIR" "$CONF_DIR" "$PROFILES_DIR" "$FLAG_DIR" "$RUN_DIR" 2>/dev/null

# Default settings (overridden by settings.conf)
WG_MODE="auto"
ROUTE_MODE="auto"
SUBNET_CIDRS=""
DISABLE_SFP_ON_START="true"
RESTORE_SFP_ON_STOP="false"
SNAT_ENABLED="true"
ALLOW_INBOUND_FORWARD="true"
IPV6_DEFAULT_ROUTE="false"
ENDPOINT_PREFER="auto"
MTU_OVERRIDE="0"
DDNS_WATCH="true"
DDNS_INTERVAL="60"
ALLOW_LISTEN_PORT_INPUT="false"

load_settings() {
    if [ -f "$SETTINGS_FILE" ]; then
        sed -i 's/\r$//' "$SETTINGS_FILE" 2>/dev/null
        . "$SETTINGS_FILE"
    fi
}

log() {
    rotate_log
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG_FILE"
}

rotate_log() {
    if [ -f "$LOG_FILE" ]; then
        _sz=$(wc -c < "$LOG_FILE" 2>/dev/null)
        if [ -n "$_sz" ] && [ "$_sz" -ge 2097152 ]; then
            tail -n 200 "$LOG_FILE" > "${LOG_FILE}.tmp" 2>/dev/null && mv "${LOG_FILE}.tmp" "$LOG_FILE"
        fi
    fi
}

get_active_profile() {
    if [ -f "$ACTIVE_PROFILE_FLAG" ]; then
        _p=$(cat "$ACTIVE_PROFILE_FLAG" 2>/dev/null | tr -d '\r\n ')
        [ -n "$_p" ] && echo "$_p" && return 0
    fi
    echo "wg0"
}

get_active_conf() {
    _p=$(get_active_profile)
    if [ "$_p" = "wg0" ] || [ ! -f "$PROFILES_DIR/${_p}.conf" ]; then
        echo "$CONF_DIR/wg0.conf"
    else
        echo "$PROFILES_DIR/${_p}.conf"
    fi
}

detect_wan_table() {
    _tbl=$(ip route show table all 2>/dev/null \
        | grep '^default' \
        | grep -v 'dev dummy' \
        | grep -v 'dev lo' \
        | grep -v "dev $IFACE" \
        | head -n 1 \
        | awk '{ for (i=1;i<=NF;i++) if ($i=="table") { print $(i+1); exit } }')
    if [ -z "$_tbl" ]; then
        _tbl=$(ip -6 route show table all 2>/dev/null \
            | grep '^default' \
            | grep -v 'dev dummy' \
            | grep -v 'dev lo' \
            | grep -v "dev $IFACE" \
            | head -n 1 \
            | awk '{ for (i=1;i<=NF;i++) if ($i=="table") { print $(i+1); exit } }')
    fi
    if [ -z "$_tbl" ]; then
        if grep -q 'sipa_eth0' /data/misc/net/rt_tables 2>/dev/null; then
            _tbl="sipa_eth0"
        fi
    fi
    echo "$_tbl"
}

detect_ap_iface() {
    if ip -o -4 addr show dev br0 2>/dev/null | grep -q 'inet '; then
        echo "br0"
        return 0
    fi
    _ap=$(ip -o -4 addr show 2>/dev/null | awk '
        $2 !~ /^(lo|dummy|sipa_eth|rmnet|wg|tailscale|tun)/ && ($4 ~ /^192\.168\./ || $4 ~ /^172\.(1[6-9]|2[0-9]|3[0-1])\./) {
            print $2; exit
        }
    ')
    if [ -z "$_ap" ]; then
        for _cand in br0 ap0 wlan1 swlan0 rndis0 usb0; do
            if ip link show "$_cand" >/dev/null 2>&1; then
                _ap="$_cand"
                break
            fi
        done
    fi
    echo "$_ap"
}

detect_lan_cidr() {
    _ap="$1"
    [ -z "$_ap" ] && _ap=$(detect_ap_iface)
    [ -z "$_ap" ] && return 0
    _cidr=$(ip route show dev "$_ap" proto kernel 2>/dev/null | awk '$1 ~ /\// { print $1; exit }')
    if [ -z "$_cidr" ]; then
        _cidr=$(ip route show table all dev "$_ap" 2>/dev/null | awk '$1 ~ /^192\.168\./ { print $1; exit }')
    fi
    echo "$_cidr"
}

get_sfp_state() {
    if [ -r /proc/net/sfp/enable ]; then
        awk '{print $1}' /proc/net/sfp/enable 2>/dev/null | tr -d '\r\n'
    else
        echo "na"
    fi
}

toggle_sfp() {
    _val="$1"
    if [ ! -w /proc/net/sfp/enable ]; then
        echo "当前设备无 /proc/net/sfp/enable 节点"
        return 1
    fi
    if [ "$_val" = "0" ] || [ "$_val" = "1" ]; then
        echo "$_val" > /proc/net/sfp/enable 2>/dev/null
        log "sfp enable set to $_val"
        echo "SFP 硬件转发已设置为: $_val"
        return 0
    fi
    echo "Usage: $0 toggle_sfp {0|1}"
    return 1
}

is_running() {
    ip link show "$IFACE" >/dev/null 2>&1
}

clear_rules() {
    for _p in $PRIO_IIF $PRIO_LAN $PRIO_SUBNET $PRIO_FWMARK $PRIO_FWMARK_GUARD $PRIO_GLOBAL; do
        while ip rule del priority "$_p" 2>/dev/null; do :; done
        while ip -6 rule del priority "$_p" 2>/dev/null; do :; done
    done
    ip route flush table "$WG_TABLE" 2>/dev/null
    ip -6 route flush table "$WG_TABLE" 2>/dev/null
}

clear_hotspot_firewall() {
    iptables -t nat -D POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null
    iptables -t mangle -D FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    iptables -t mangle -D FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    ip6tables -t mangle -D FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    ip6tables -t mangle -D FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null

    iptables -D FORWARD -j WG_HOTSPOT 2>/dev/null
    iptables -F WG_HOTSPOT 2>/dev/null
    iptables -X WG_HOTSPOT 2>/dev/null

    ip6tables -D FORWARD -j WG_HOTSPOT6 2>/dev/null
    ip6tables -F WG_HOTSPOT6 2>/dev/null
    ip6tables -X WG_HOTSPOT6 2>/dev/null

    if [ -f "$LISTEN_PORT_FLAG" ]; then
        _lp=$(cat "$LISTEN_PORT_FLAG" 2>/dev/null | tr -d '\r\n ')
        if [ -n "$_lp" ] && [ "$_lp" -gt 0 ] 2>/dev/null; then
            iptables -D INPUT -p udp --dport "$_lp" -j ACCEPT 2>/dev/null
            ip6tables -D INPUT -p udp --dport "$_lp" -j ACCEPT 2>/dev/null
        fi
        rm -f "$LISTEN_PORT_FLAG"
    fi
}

apply_hotspot_firewall() {
    _enable="$1"
    clear_hotspot_firewall
    if [ "$_enable" != "1" ]; then
        log "hotspot firewall disabled"
        return 0
    fi

    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null
    echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null

    # IPv4 custom FORWARD chain
    iptables -N WG_HOTSPOT 2>/dev/null
    iptables -F WG_HOTSPOT
    iptables -I FORWARD 1 -j WG_HOTSPOT
    iptables -A WG_HOTSPOT -o "$IFACE" -j ACCEPT
    if [ "$ALLOW_INBOUND_FORWARD" = "true" ]; then
        iptables -A WG_HOTSPOT -i "$IFACE" -j ACCEPT
    else
        iptables -A WG_HOTSPOT -i "$IFACE" -m state --state ESTABLISHED,RELATED -j ACCEPT
    fi

    # IPv4 SNAT (MASQUERADE) - ZTE U30 Air has CONFIG_IP_NF_TARGET_MASQUERADE=y
    if [ "$SNAT_ENABLED" = "true" ]; then
        iptables -t nat -I POSTROUTING 1 -o "$IFACE" -j MASQUERADE 2>/dev/null
    fi

    # TCP MSS Clamping (prevents HTTPS stalls over cellular + WireGuard MTU)
    iptables -t mangle -I FORWARD 1 -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    iptables -t mangle -I FORWARD 1 -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null

    # IPv6 FORWARD + MSS Clamping (Note: NO ip6tables -t nat since U30 Air kernel lacks CONFIG_IP6_NF_NAT)
    ip6tables -N WG_HOTSPOT6 2>/dev/null
    ip6tables -F WG_HOTSPOT6
    ip6tables -I FORWARD 1 -j WG_HOTSPOT6 2>/dev/null
    ip6tables -A WG_HOTSPOT6 -o "$IFACE" -j ACCEPT 2>/dev/null
    if [ "$ALLOW_INBOUND_FORWARD" = "true" ]; then
        ip6tables -A WG_HOTSPOT6 -i "$IFACE" -j ACCEPT 2>/dev/null
    else
        ip6tables -A WG_HOTSPOT6 -i "$IFACE" -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null
    fi
    ip6tables -t mangle -I FORWARD 1 -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    ip6tables -t mangle -I FORWARD 1 -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null

    log "hotspot firewall applied (SNAT=$SNAT_ENABLED, INBOUND=$ALLOW_INBOUND_FORWARD)"
}

apply_routing() {
    clear_rules

    _wan=$(detect_wan_table)
    _ap=$(detect_ap_iface)
    _lan=$(detect_lan_cidr "$_ap")

    if [ -n "$_wan" ]; then
        echo "$_wan" > "$WAN_TABLE_FLAG"
    fi

    # 1. Anti-hijack return traffic from wg0 -> main (LAN)
    ip rule add iif "$IFACE" lookup main priority "$PRIO_IIF" 2>/dev/null
    ip -6 rule add iif "$IFACE" lookup main priority "$PRIO_IIF" 2>/dev/null

    # 2. Protect local LAN / UFI-TOOLS management UI (e.g. 192.168.0.0/24 on br0)
    if [ -n "$_lan" ]; then
        ip rule add to "$_lan" lookup main priority "$PRIO_LAN" 2>/dev/null
    fi

    # 3. Anti-loop: outer WireGuard UDP packets & wg-ufi DDNS queries marked with 0xca6c always exit WAN
    if [ -n "$_wan" ]; then
        ip rule add fwmark "$WG_FWMARK" lookup "$_wan" priority "$PRIO_FWMARK" 2>/dev/null
        ip rule add fwmark "$WG_FWMARK" unreachable priority "$PRIO_FWMARK_GUARD" 2>/dev/null
        ip -6 rule add fwmark "$WG_FWMARK" lookup "$_wan" priority "$PRIO_FWMARK" 2>/dev/null
        ip -6 rule add fwmark "$WG_FWMARK" unreachable priority "$PRIO_FWMARK_GUARD" 2>/dev/null
    else
        log "WARN: WAN routing table not detected; anti-loop fwmark rule skipped"
    fi

    # 4. Determine effective route mode (auto | subnet | global)
    _eff_global_v4=0
    _eff_global_v6=0
    case "$ROUTE_MODE" in
        global)
            _eff_global_v4=1
            [ "$IPV6_DEFAULT_ROUTE" = "true" ] && [ "$WG_CONF_HAS_DEFAULT_V6" = "1" ] && _eff_global_v6=1
            ;;
        subnet)
            _eff_global_v4=0
            _eff_global_v6=0
            ;;
        *)
            [ "$WG_CONF_HAS_DEFAULT_V4" = "1" ] && _eff_global_v4=1
            [ "$IPV6_DEFAULT_ROUTE" = "true" ] && [ "$WG_CONF_HAS_DEFAULT_V6" = "1" ] && _eff_global_v6=1
            ;;
    esac

    # 5. Apply IPv4 routes to dedicated table 51820
    if [ "$_eff_global_v4" = "1" ]; then
        ip route replace default dev "$IFACE" table "$WG_TABLE" 2>/dev/null
        # Because prio 5240/5241 already catch fwmark 0xca6c and prio 1040 catches LAN,
        # prio 5250 "from all" safely routes everything else without requiring "not fwmark" syntax.
        ip rule add from all lookup "$WG_TABLE" priority "$PRIO_GLOBAL" 2>/dev/null
        log "routing IPv4 GLOBAL mode via $IFACE (table=$WG_TABLE, wan=$_wan, lan=$_lan)"
    else
        _v4_list=""
        if [ "$ROUTE_MODE" = "subnet" ] && [ -n "$SUBNET_CIDRS" ]; then
            _v4_list=$(echo "$SUBNET_CIDRS" | tr ',' ' ')
        else
            _v4_list="$WG_CONF_ALLOWED_V4"
        fi
        for _cidr in $_v4_list; do
            [ "$_cidr" = "0.0.0.0/0" ] && continue
            case "$_cidr" in
                *:*) continue ;;
            esac
            ip route replace "$_cidr" dev "$IFACE" table "$WG_TABLE" 2>/dev/null
            ip rule add to "$_cidr" lookup "$WG_TABLE" priority "$PRIO_SUBNET" 2>/dev/null
        done
        log "routing IPv4 SUBNET mode via $IFACE: $_v4_list (wan=$_wan, lan=$_lan)"
    fi

    # 6. Apply IPv6 routes
    if [ "$_eff_global_v6" = "1" ]; then
        ip -6 route replace default dev "$IFACE" table "$WG_TABLE" 2>/dev/null
        ip -6 rule add from all lookup "$WG_TABLE" priority "$PRIO_GLOBAL" 2>/dev/null
        log "routing IPv6 GLOBAL mode via $IFACE"
    else
        for _cidr6 in $WG_CONF_ALLOWED_V6; do
            [ "$_cidr6" = "::/0" ] && continue
            ip -6 route replace "$_cidr6" dev "$IFACE" table "$WG_TABLE" 2>/dev/null
            ip -6 rule add to "$_cidr6" lookup "$WG_TABLE" priority "$PRIO_SUBNET" 2>/dev/null
        done
        if [ -n "$WG_CONF_ALLOWED_V6" ]; then
            log "routing IPv6 SUBNET mode via $IFACE: $WG_CONF_ALLOWED_V6"
        fi
    fi

    # 7. Optional inbound ListenPort allow (for server mode)
    if [ "$ALLOW_LISTEN_PORT_INPUT" = "true" ] && [ -n "$WG_CONF_LISTEN_PORT" ] && [ "$WG_CONF_LISTEN_PORT" -gt 0 ] 2>/dev/null; then
        iptables -I INPUT 1 -p udp --dport "$WG_CONF_LISTEN_PORT" -j ACCEPT 2>/dev/null
        ip6tables -I INPUT 1 -p udp --dport "$WG_CONF_LISTEN_PORT" -j ACCEPT 2>/dev/null
        echo "$WG_CONF_LISTEN_PORT" > "$LISTEN_PORT_FLAG"
        log "opened inbound UDP port $WG_CONF_LISTEN_PORT"
    fi
}

stop_ddns_watch() {
    if [ -f "$WATCH_PID" ]; then
        _wp=$(cat "$WATCH_PID" 2>/dev/null | tr -d '\r\n ')
        [ -n "$_wp" ] && kill "$_wp" 2>/dev/null
        rm -f "$WATCH_PID"
    fi
    pkill -f "kano_wireguard/service.sh ddns_watch" 2>/dev/null || true
}

start_ddns_watch() {
    stop_ddns_watch
    [ "$DDNS_WATCH" != "true" ] && return 0
    [ -z "$WG_CONF_DOMAIN_PEERS" ] && return 0
    nohup /system/bin/sh "$MODULE_DIR/service.sh" ddns_watch >/dev/null 2>&1 &
    echo $! > "$WATCH_PID"
    log "started ddns_watch (interval=${DDNS_INTERVAL}s)"
}

ddns_watch_loop() {
    load_settings
    _conf=$(get_active_conf)
    _interval="$DDNS_INTERVAL"
    [ -z "$_interval" ] || [ "$_interval" -lt 15 ] 2>/dev/null && _interval=60

    while is_running; do
        sleep "$_interval"
        is_running || break
        load_settings
        [ "$DDNS_WATCH" != "true" ] && break

        _env=$("$WG_BIN" parse-conf --conf "$_conf" --format env 2>/dev/null) || continue
        eval "$_env"
        [ -z "$WG_CONF_DOMAIN_PEERS" ] && continue

        _uapi_arg=""
        [ -S "$UAPI_SOCK" ] && _uapi_arg="--uapi $UAPI_SOCK"
        _st=$("$WG_BIN" status --iface "$IFACE" $_uapi_arg 2>/dev/null)

        for _item in $WG_CONF_DOMAIN_PEERS; do
            _pk="${_item%%|*}"
            _ep="${_item#*|}"
            # Check whether this peer's last_handshake_ago_sec is -1 or > 180
            _need_refresh=$(echo "$_st" | awk -v pk="$_pk" '
                index($0, pk) { found=1 }
                found && /"last_handshake_ago_sec"/ {
                    gsub(/[^0-9-]/, "", $2)
                    if ($2 < 0 || $2 >= 180) print "1"
                    else print "0"
                    exit
                }
            ')
            if [ "$_need_refresh" = "1" ]; then
                _res=$("$WG_BIN" set-endpoint --iface "$IFACE" --pubkey "$_pk" --endpoint "$_ep" $_uapi_arg --fwmark "$WG_FWMARK" --prefer "$ENDPOINT_PREFER" 2>&1)
                if [ $? -eq 0 ]; then
                    log "ddns_watch refreshed $_ep -> $_res"
                else
                    log "ddns_watch failed for $_ep: $_res"
                fi
            fi
        done
    done
    rm -f "$WATCH_PID"
}

start_service() {
    load_settings
    if [ ! -x "$WG_BIN" ]; then
        chmod 755 "$WG_BIN" 2>/dev/null
    fi
    if [ ! -x "$WG_BIN" ]; then
        echo "错误: 缺少可执行文件 $WG_BIN"
        return 1
    fi

    _conf=$(get_active_conf)
    if [ ! -f "$_conf" ]; then
        echo "错误: 未找到配置文件 $_conf"
        return 1
    fi
    chmod 600 "$_conf" 2>/dev/null

    # Validate & parse config via wg-ufi (zero jq dependency)
    _env=$("$WG_BIN" parse-conf --conf "$_conf" --format env 2>&1)
    if [ $? -ne 0 ]; then
        log "config validation failed: $_env"
        echo "配置校验失败: $_env"
        return 1
    fi
    eval "$_env"

    if is_running; then
        stop_service >/dev/null 2>&1
    fi

    log "=== Starting WireGuard ($IFACE, profile=$(get_active_profile), req_mode=$WG_MODE, route_mode=$ROUTE_MODE) ==="

    # Auto-disable Unisoc SFP hardware forwarding if configured
    if [ "$DISABLE_SFP_ON_START" = "true" ] && [ -w /proc/net/sfp/enable ]; then
        _cur_sfp=$(get_sfp_state)
        echo "$_cur_sfp" > "$SFP_PREV_FLAG"
        if [ "$_cur_sfp" != "0" ]; then
            echo 0 > /proc/net/sfp/enable 2>/dev/null
            log "disabled Unisoc SFP (/proc/net/sfp/enable: $_cur_sfp -> 0)"
        fi
    fi

    # Decide kernel vs userspace mode
    _chosen_mode="$WG_MODE"
    if [ "$_chosen_mode" = "auto" ] || [ -z "$_chosen_mode" ]; then
        if [ -d /sys/module/wireguard ]; then
            _chosen_mode="kernel"
        else
            _probe=$("$WG_BIN" probe 2>/dev/null)
            if echo "$_probe" | grep -q '"recommended_mode": "kernel"'; then
                _chosen_mode="kernel"
            else
                _chosen_mode="userspace"
            fi
        fi
    fi

    _mtu="$WG_CONF_MTU"
    if [ -n "$MTU_OVERRIDE" ] && [ "$MTU_OVERRIDE" -gt 0 ] 2>/dev/null; then
        _mtu="$MTU_OVERRIDE"
    fi
    [ -z "$_mtu" ] || [ "$_mtu" -le 0 ] 2>/dev/null && _mtu="1420"

    _uapi_arg=""
    if [ "$_chosen_mode" = "kernel" ]; then
        _out=$("$WG_BIN" link-up --iface "$IFACE" --conf "$_conf" --mode kernel --mtu "$_mtu" 2>&1)
        if [ $? -ne 0 ]; then
            log "kernel link-up failed ($_out), falling back to userspace mode"
            if [ "$WG_MODE" = "kernel" ]; then
                echo "内核态创建接口失败: $_out"
                return 1
            fi
            _chosen_mode="userspace"
        fi
    fi

    if [ "$_chosen_mode" = "userspace" ]; then
        rm -f "$UAPI_SOCK"
        nohup "$WG_BIN" daemon --iface "$IFACE" --uapi "$UAPI_SOCK" --mtu "$_mtu" >> "$LOG_FILE" 2>&1 &
        echo $! > "$DAEMON_PID"
        _waited=0
        while [ ! -S "$UAPI_SOCK" ] && [ "$_waited" -lt 50 ]; do
            sleep 0.1
            _waited=$((_waited + 1))
        done
        if [ ! -S "$UAPI_SOCK" ]; then
            log "userspace daemon failed to create $UAPI_SOCK"
            echo "用户态 WireGuard 启动失败，请查看日志"
            return 1
        fi
        _uapi_arg="--uapi $UAPI_SOCK"
        _out=$("$WG_BIN" link-up --iface "$IFACE" --conf "$_conf" --mode userspace --mtu "$_mtu" 2>&1)
        if [ $? -ne 0 ]; then
            log "userspace link-up failed: $_out"
            stop_service >/dev/null 2>&1
            echo "配置网卡地址失败: $_out"
            return 1
        fi
    fi

    echo "$_chosen_mode" > "$MODE_FLAG"

    # Install anti-loop fwmark rule BEFORE resolving DDNS endpoint so DNS queries with SO_MARK work reliably
    apply_routing

    # Apply keys, peers, endpoints & fwmark
    _apply_out=$("$WG_BIN" apply --iface "$IFACE" --conf "$_conf" $_uapi_arg --fwmark "$WG_FWMARK" --prefer "$ENDPOINT_PREFER" 2>&1)
    if [ $? -ne 0 ]; then
        log "wg-ufi apply failed: $_apply_out"
        stop_service >/dev/null 2>&1
        echo "下发 WireGuard 配置失败: $_apply_out"
        return 1
    fi

    # Hotspot forwarding (enabled by default if flag exists)
    if [ -f "$AP_ACCESS_FLAG" ]; then
        apply_hotspot_firewall 1
    fi

    start_ddns_watch

    log "WireGuard started successfully (mode=$_chosen_mode, mtu=$_mtu, iface=$IFACE)"
    echo "WireGuard 已启动 (模式: $_chosen_mode, MTU: $_mtu)"
    return 0
}

stop_service() {
    load_settings
    stop_ddns_watch
    clear_hotspot_firewall
    clear_rules

    "$WG_BIN" link-down --iface "$IFACE" >/dev/null 2>&1 || ip link del dev "$IFACE" 2>/dev/null

    if [ -f "$DAEMON_PID" ]; then
        _dp=$(cat "$DAEMON_PID" 2>/dev/null | tr -d '\r\n ')
        [ -n "$_dp" ] && kill "$_dp" 2>/dev/null
        rm -f "$DAEMON_PID"
    fi
    pkill -f "wg-ufi daemon --iface $IFACE" 2>/dev/null || true
    rm -f "$UAPI_SOCK" "$MODE_FLAG"

    if [ "$RESTORE_SFP_ON_STOP" = "true" ] && [ -f "$SFP_PREV_FLAG" ] && [ -w /proc/net/sfp/enable ]; then
        _prev=$(cat "$SFP_PREV_FLAG" 2>/dev/null | tr -d '\r\n ')
        if [ "$_prev" = "0" ] || [ "$_prev" = "1" ]; then
            echo "$_prev" > /proc/net/sfp/enable 2>/dev/null
            log "restored SFP to $_prev"
        fi
    fi
    rm -f "$WAN_TABLE_FLAG"

    log "WireGuard stopped cleanly"
    echo "WireGuard 已停止"
    return 0
}

status_json() {
    load_settings
    _uapi_arg=""
    [ -S "$UAPI_SOCK" ] && _uapi_arg="--uapi $UAPI_SOCK"
    _wg_json=$("$WG_BIN" status --iface "$IFACE" $_uapi_arg 2>/dev/null)
    [ -z "$_wg_json" ] && _wg_json='{"interface":"wg0","running":false,"mode":"stopped","mtu":0,"addresses":[],"peers":[]}'

    _sfp=$(get_sfp_state)
    _ap_on="false"
    [ -f "$AP_ACCESS_FLAG" ] && _ap_on="true"
    _boot_on="false"
    grep -q '/data/kano_wireguard/service.sh start' "$BOOT_FILE" 2>/dev/null && _boot_on="true"
    _wan=$(detect_wan_table)
    _ap=$(detect_ap_iface)
    _lan=$(detect_lan_cidr "$_ap")
    _prof=$(get_active_profile)

    _snat="false"
    [ "$SNAT_ENABLED" = "true" ] && _snat="true"
    _ddns="false"
    [ "$DDNS_WATCH" = "true" ] && _ddns="true"
    _inb="false"
    [ "$ALLOW_INBOUND_FORWARD" = "true" ] && _inb="true"
    _v6def="false"
    [ "$IPV6_DEFAULT_ROUTE" = "true" ] && _v6def="true"

    printf '{\n  "wg": %s,\n  "sfp_enable": "%s",\n  "hotspot_enabled": %s,\n  "boot_enabled": %s,\n  "route_mode": "%s",\n  "wg_mode_setting": "%s",\n  "active_profile": "%s",\n  "wan_table": "%s",\n  "ap_iface": "%s",\n  "lan_cidr": "%s",\n  "snat_enabled": %s,\n  "allow_inbound": %s,\n  "ipv6_default_route": %s,\n  "ddns_watch": %s,\n  "endpoint_prefer": "%s",\n  "subnet_cidrs": "%s"\n}\n' \
        "$_wg_json" "$_sfp" "$_ap_on" "$_boot_on" "$ROUTE_MODE" "$WG_MODE" "$_prof" "$_wan" "$_ap" "$_lan" "$_snat" "$_inb" "$_v6def" "$_ddns" "$ENDPOINT_PREFER" "$SUBNET_CIDRS"
}

toggle_ap_access() {
    load_settings
    if [ "$1" = "1" ]; then
        touch "$AP_ACCESS_FLAG"
        if is_running; then
            apply_hotspot_firewall 1
        fi
        echo "已开启热点转发 (连接本机热点的设备将共享 WireGuard 隧道)"
    else
        rm -f "$AP_ACCESS_FLAG"
        apply_hotspot_firewall 0
        echo "已关闭热点转发"
    fi
}

list_profiles() {
    echo "wg0"
    for _f in "$PROFILES_DIR"/*.conf; do
        [ -f "$_f" ] || continue
        _n=$(basename "$_f" .conf)
        [ "$_n" != "wg0" ] && echo "$_n"
    done
}

switch_profile() {
    _name=$(echo "$1" | tr -cd 'A-Za-z0-9_-')
    [ -z "$_name" ] && echo "非法配置名称" && return 1
    if [ "$_name" != "wg0" ] && [ ! -f "$PROFILES_DIR/${_name}.conf" ]; then
        cp "$CONF_DIR/wg0.conf" "$PROFILES_DIR/${_name}.conf" 2>/dev/null || touch "$PROFILES_DIR/${_name}.conf"
        chmod 600 "$PROFILES_DIR/${_name}.conf" 2>/dev/null
    fi
    echo "$_name" > "$ACTIVE_PROFILE_FLAG"
    echo "已切换至配置档案: $_name"
}

delete_profile() {
    _name=$(echo "$1" | tr -cd 'A-Za-z0-9_-')
    if [ -z "$_name" ] || [ "$_name" = "wg0" ]; then
        echo "默认配置 wg0 不可删除"
        return 1
    fi
    rm -f "$PROFILES_DIR/${_name}.conf"
    if [ "$(get_active_profile)" = "$_name" ]; then
        echo "wg0" > "$ACTIVE_PROFILE_FLAG"
    fi
    echo "已删除配置档案: $_name"
}

diag() {
    load_settings
    echo "=== Kernel & Binary Probe ==="
    uname -a
    "$WG_BIN" probe 2>&1
    echo "=== SFP & Forwarding ==="
    echo "sfp/enable=$(get_sfp_state) ipv4_fwd=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null) ipv6_fwd=$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)"
    echo "wan_table=$(detect_wan_table) ap_iface=$(detect_ap_iface) lan_cidr=$(detect_lan_cidr)"
    echo "=== WireGuard Status ==="
    _uapi_arg=""
    [ -S "$UAPI_SOCK" ] && _uapi_arg="--uapi $UAPI_SOCK"
    "$WG_BIN" status --iface "$IFACE" $_uapi_arg 2>&1
    echo "=== Interface ($IFACE) ==="
    ip addr show dev "$IFACE" 2>&1
    echo "=== IPv4 Policy Rules (prio < 10000) ==="
    ip rule show 2>&1 | head -n 25
    echo "=== Table $WG_TABLE IPv4 ==="
    ip route show table "$WG_TABLE" 2>&1
    echo "=== Table $WG_TABLE IPv6 ==="
    ip -6 route show table "$WG_TABLE" 2>&1
    echo "=== iptables WG_HOTSPOT / NAT / MSS ==="
    iptables -S WG_HOTSPOT 2>&1
    iptables -t nat -S POSTROUTING 2>&1 | grep "$IFACE" || echo "(no POSTROUTING NAT for $IFACE)"
    iptables -t mangle -S FORWARD 2>&1 | grep "$IFACE" || echo "(no MSS clamping for $IFACE)"
}

case "$1" in
    start)
        start_service
        ;;
    stop)
        stop_service
        ;;
    restart)
        stop_service
        sleep 1
        start_service
        ;;
    status_json)
        status_json
        ;;
    probe)
        "$WG_BIN" probe
        ;;
    genkeypair)
        "$WG_BIN" genkeypair
        ;;
    validate)
        "$WG_BIN" parse-conf --conf "$(get_active_conf)"
        ;;
    enable_ap_access)
        toggle_ap_access 1
        ;;
    disable_ap_access)
        toggle_ap_access 0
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
    active_conf_path)
        get_active_conf
        ;;
    ping)
        [ -z "$2" ] && echo "Usage: $0 ping <ip_or_host>" && exit 1
        if echo "$2" | grep -q ':'; then
            ping6 -c 4 -W 3 "$2" 2>&1
        else
            ping -c 4 -W 3 "$2" 2>&1
        fi
        ;;
    diag)
        diag
        ;;
    ddns_watch)
        ddns_watch_loop
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status_json|probe|genkeypair|validate|enable_ap_access|disable_ap_access|toggle_sfp 0|1|list_profiles|switch_profile <name>|delete_profile <name>|active_conf_path|ping <host>|diag}"
        exit 1
        ;;
esac
