//<script>
(async () => {
    const ROOT_ID = 'IFRAME_KANO_WIREGUARD';
    const MOD_DIR = '/data/kano_wireguard';
    const SVC = `${MOD_DIR}/service.sh`;
    const CONF_DIR = `${MOD_DIR}/conf`;
    const SETTINGS_FILE = `${MOD_DIR}/settings.conf`;
    const LOG_FILE = `${MOD_DIR}/wireguard.log`;
    const BOOT_SH = '/sdcard/ufi_tools_boot.sh';
    const UPLOAD_DIR = '/data/data/com.minikano.f50_sms/files';
    const CURL_BIN = '/data/data/com.minikano.f50_sms/files/curl';
    const COLLAPSE_KEY = '#collapse_kano_wg';

    // 清理旧实例（防止热重载或重复挂载冲突）
    if (typeof window.__KANO_WG_CLEANUP__ === 'function') {
        try { window.__KANO_WG_CLEANUP__(); } catch { }
    }
    const oldRoot = document.getElementById(ROOT_ID);
    if (oldRoot) oldRoot.remove();

    const state = {
        installed: false,
        running: false,
        bootEnabled: false,
        hotspotEnabled: false,
        sfpState: 'unknown',
        activeProfile: 'wg0',
        profiles: ['wg0'],
        rightTab: 'peers', // 'peers' | 'log'
        lastStatus: null,
        lastLogText: '',
        pollTimer: null,
        pollingInFlight: false,
        destroyed: false,
    };

    const toast = (msg, color = '', delay = 3500) => {
        if (typeof createToast === 'function') {
            createToast(msg, color, delay);
        } else {
            console.log('[WireGuard]', msg);
        }
    };

    const esc = (s) => {
        if (typeof escapeHtml === 'function') return escapeHtml(s);
        return String(s ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    };

    const fmtBytes = (n) => {
        const v = Number(n || 0);
        if (typeof formatBytes === 'function') return formatBytes(v);
        if (v < 1024) return `${v} B`;
        if (v < 1048576) return `${(v / 1024).toFixed(2)} KB`;
        if (v < 1073741824) return `${(v / 1048576).toFixed(2)} MB`;
        return `${(v / 1073741824).toFixed(2)} GB`;
    };

    const fmtAgo = (sec, unixTs) => {
        if (!unixTs || unixTs <= 0) return '尚未握手';
        if (sec < 60) return `${sec} 秒前`;
        if (sec < 3600) return `${Math.floor(sec / 60)} 分 ${sec % 60} 秒前`;
        const h = Math.floor(sec / 3600);
        const m = Math.floor((sec % 3600) / 60);
        return `${h} 小时 ${m} 分前`;
    };

    const randId = () => Math.random().toString(36).slice(2, 8);

    const checkRoot = async () => {
        try {
            const res = await runShellWithRoot('whoami', 5000);
            return !!(res && res.success && String(res.content || '').includes('root'));
        } catch {
            return false;
        }
    };

    const requireRoot = async () => {
        if (!(await checkRoot())) {
            toast('未开启「高级功能」或 Root Shell 不可用，请先开启高级功能！', 'red', 5000);
            return false;
        }
        return true;
    };

    const isWeakToken = () => {
        try {
            if (typeof SHA256 === 'function' && typeof KANO_TOKEN === 'string' && KANO_TOKEN) {
                const weak = ['admin', 'password', '123456', '12345678', 'root'];
                return weak.some(w => SHA256(w) === KANO_TOKEN.toUpperCase());
            }
        } catch { }
        return false;
    };

    const isInstalled = async () => {
        const res = await runShellWithRoot(`test -x "${MOD_DIR}/bin/wg-ufi" && test -x "${SVC}" && echo YES || echo NO`, 5000);
        return !!(res && res.success && String(res.content || '').includes('YES'));
    };

    // 通过 UFI-TOOLS 原生 /api/upload_img 写入任意文本或二进制文件到设备指定路径
    const uploadTextToDevice = async (textContent, filename, destPath, chmodMode = '600') => {
        const file = new File([textContent], filename, { type: 'text/plain' });
        const formData = new FormData();
        formData.append('file', file);
        const upRes = await (await fetch(`${KANO_baseURL}/upload_img`, {
            method: 'POST',
            headers: common_headers,
            body: formData,
        })).json();
        if (!upRes || !upRes.url) {
            throw new Error(upRes?.error || '文件上传接口返回为空');
        }
        const srcPath = `${UPLOAD_DIR}${upRes.url}`;
        const mvRes = await runShellWithRoot(`
            mkdir -p "$(dirname '${destPath}')"
            mv "${srcPath}" "${destPath}"
            sed -i 's/\\r$//' "${destPath}" 2>/dev/null
            chmod ${chmodMode} "${destPath}"
            test -f "${destPath}" && echo OK
        `, 15000);
        if (!mvRes.success || !String(mvRes.content || '').includes('OK')) {
            throw new Error(mvRes.content || '移动到目标目录失败');
        }
        return true;
    };

    const uploadBinaryFileToDevice = async (file, destPath) => {
        const formData = new FormData();
        formData.append('file', file);
        const upRes = await (await fetch(`${KANO_baseURL}/upload_img`, {
            method: 'POST',
            headers: common_headers,
            body: formData,
        })).json();
        if (!upRes || !upRes.url) {
            throw new Error(upRes?.error || '上传安装包失败');
        }
        const srcPath = `${UPLOAD_DIR}${upRes.url}`;
        const mvRes = await runShellWithRoot(`mv "${srcPath}" "${destPath}" && test -f "${destPath}" && echo OK`, 20000);
        if (!mvRes.success || !String(mvRes.content || '').includes('OK')) {
            throw new Error(mvRes.content || '移动离线包失败');
        }
        return true;
    };

    const installFromZipOnDevice = async (zipPath) => {
        toast('正在解压并部署 WireGuard 组件...', '', 5000);
        const res = await runShellWithRoot(`
            set -e
            mkdir -p "${MOD_DIR}_tmp"
            rm -rf "${MOD_DIR}_tmp"/*
            unzip -o "${zipPath}" -d "${MOD_DIR}_tmp" >/dev/null
            SRC_ROOT="${MOD_DIR}_tmp"
            if [ -d "${MOD_DIR}_tmp/kano_wireguard" ]; then
                SRC_ROOT="${MOD_DIR}_tmp/kano_wireguard"
            elif [ -d "${MOD_DIR}_tmp/device" ]; then
                SRC_ROOT="${MOD_DIR}_tmp/device"
            fi
            mkdir -p "${MOD_DIR}/bin" "${CONF_DIR}" "${MOD_DIR}/flag" "${MOD_DIR}/run"
            if [ -f "$SRC_ROOT/bin/wg-ufi" ]; then
                rm -f "${MOD_DIR}/bin/wg-ufi"
                cp -f "$SRC_ROOT/bin/wg-ufi" "${MOD_DIR}/bin/wg-ufi"
            elif [ -f "$SRC_ROOT/wg-ufi" ]; then
                rm -f "${MOD_DIR}/bin/wg-ufi"
                cp -f "$SRC_ROOT/wg-ufi" "${MOD_DIR}/bin/wg-ufi"
            fi
            cp -f "$SRC_ROOT/service.sh" "${SVC}"
            if [ -f "$SRC_ROOT/settings.conf" ] && [ ! -f "${SETTINGS_FILE}" ]; then
                cp -f "$SRC_ROOT/settings.conf" "${SETTINGS_FILE}"
            fi
            if [ -f "$SRC_ROOT/conf/wg0.conf" ] && [ ! -f "${CONF_DIR}/wg0.conf" ]; then
                cp -f "$SRC_ROOT/conf/wg0.conf" "${CONF_DIR}/wg0.conf"
            elif [ -f "$SRC_ROOT/conf/wg0.conf.example" ] && [ ! -f "${CONF_DIR}/wg0.conf" ]; then
                cp -f "$SRC_ROOT/conf/wg0.conf.example" "${CONF_DIR}/wg0.conf"
            fi
            sed -i 's/\\r$//' "${SVC}" "${SETTINGS_FILE}" 2>/dev/null || true
            chmod 755 "${MOD_DIR}/bin/wg-ufi" "${SVC}"
            chmod 600 "${CONF_DIR}"/*.conf 2>/dev/null || true
            rm -rf "${MOD_DIR}_tmp" "${zipPath}"
            test -x "${MOD_DIR}/bin/wg-ufi" && test -x "${SVC}"
            "${SVC}" probe
        `, 60000);
        if (!res.success || !String(res.content || '').includes('recommended_mode')) {
            throw new Error(`部署校验失败：${res.content || '请确认压缩包内含 bin/wg-ufi 与 service.sh'}`);
        }
        return res.content;
    };

    const copyToClipboard = async (text) => {
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(text);
                toast('已复制到剪贴板', 'green', 2000);
                return;
            }
        } catch { }
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.cssText = 'position:fixed;opacity:0;left:-9999px;';
        document.body.appendChild(ta);
        ta.select();
        try {
            document.execCommand('copy');
            toast('已复制到剪贴板', 'green', 2000);
        } catch {
            toast('复制失败，请手动选中复制', 'red', 2500);
        }
        ta.remove();
    };

    const downloadTextAsFile = (filename, content) => {
        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    };

    // 等待主界面容器挂载
    let anchor = null;
    for (let i = 0; i < 60; i++) {
        anchor = document.querySelector('.functions-container');
        if (anchor) break;
        await new Promise(r => setTimeout(r, 150));
    }
    if (!anchor) return;

    const html = `
<div id="${ROOT_ID}" style="width:100%;margin-top:10px;">
    <style>
        #${ROOT_ID} .wg-bar { display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-bottom:8px; }
        #${ROOT_ID} .wg-chip {
            display:inline-flex; align-items:center; gap:5px;
            padding:4px 9px; border-radius:8px; font-size:12px;
            background:var(--dark-tag-color, rgba(75,85,99,0.5));
            color:var(--dark-text-color, #eee);
        }
        #${ROOT_ID} .wg-chip-ok { background:rgba(16,185,129,0.22); border:1px solid rgba(16,185,129,0.55); color:#6ee7b7; }
        #${ROOT_ID} .wg-chip-off { background:rgba(239,68,68,0.18); border:1px solid rgba(239,68,68,0.45); color:#fca5a5; }
        #${ROOT_ID} .wg-chip-warn { background:rgba(245,158,11,0.22); border:1px solid rgba(245,158,11,0.55); color:#fcd34d; }
        #${ROOT_ID} .wg-chip-info { background:rgba(56,189,248,0.18); border:1px solid rgba(56,189,248,0.45); color:#7dd3fc; }
        #${ROOT_ID} .wg-grid { display:flex; flex-wrap:wrap; gap:10px; width:100%; }
        #${ROOT_ID} .wg-col { flex:1 1 320px; min-width:0; display:flex; flex-direction:column; gap:6px; }
        #${ROOT_ID} .wg-head { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:6px; }
        #${ROOT_ID} .wg-head-actions { display:flex; flex-wrap:wrap; gap:4px; align-items:center; }
        #${ROOT_ID} .wg-mini-btn { margin:0 !important; padding:3px 8px; font-size:12px; cursor:pointer; }
        #${ROOT_ID} .wg-editor {
            width:100%; height:320px; box-sizing:border-box;
            font-family:ui-monospace,SFMono-Regular,Consolas,monospace;
            font-size:12px !important; line-height:1.45;
            padding:8px; border-radius:8px; border:1px solid rgba(255,255,255,0.16);
            background:rgba(15,23,42,0.75); color:#e2e8f0;
            white-space:pre; overflow:auto; resize:vertical;
        }
        #${ROOT_ID} .wg-log {
            width:100%; height:320px; box-sizing:border-box;
            font-family:ui-monospace,SFMono-Regular,Consolas,monospace;
            font-size:11.5px !important; line-height:1.45;
            padding:8px; border-radius:8px; border:1px solid rgba(255,255,255,0.14);
            background:rgba(0,0,0,0.72); color:#4ade80;
            white-space:pre-wrap; word-break:break-all; overflow:auto;
        }
        #${ROOT_ID} .wg-peers-box {
            width:100%; height:320px; box-sizing:border-box; overflow:auto;
            padding:8px; border-radius:8px; border:1px solid rgba(255,255,255,0.14);
            background:rgba(15,23,42,0.58); display:flex; flex-direction:column; gap:8px;
        }
        #${ROOT_ID} .wg-peer-card {
            padding:8px 10px; border-radius:8px; font-size:12px; line-height:1.5;
            background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.1);
        }
        #${ROOT_ID} .wg-peer-row { display:flex; flex-wrap:wrap; justify-content:space-between; gap:6px; align-items:center; }
        #${ROOT_ID} .wg-mono { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11.5px; }
        #${ROOT_ID} .wg-install-box {
            padding:16px; border-radius:10px; background:rgba(15,23,42,0.55);
            border:1px dashed rgba(135,206,235,0.45); display:flex; flex-direction:column; gap:10px;
        }
        #${ROOT_ID} .wg-select {
            padding:3px 6px; border-radius:6px; font-size:12px;
            background:rgba(15,23,42,0.85); color:#eee; border:1px solid rgba(135,206,235,0.5);
        }
    </style>

    <div class="title" style="margin:6px 0;">
        <strong>🔐 WireGuard 组网</strong>
        <div style="display:inline-block;" id="collapse_wg_btn"></div>
    </div>
    <div class="collapse" id="collapse_kano_wg" data-name="close" style="height:0px;overflow:hidden;">
        <div class="collapse_box">
            <!-- 未安装部署向导 -->
            <div id="wg_install_panel" style="display:none;margin-bottom:10px;">
                <div class="wg-install-box">
                    <div style="font-size:14px;">🚀 尚未在设备部署 WireGuard 运行时（<span class="wg-mono">/data/kano_wireguard</span>）</div>
                    <div style="font-size:12px;opacity:.85;line-height:1.5;">
                        支持内核态原生 WireGuard（如 U30 Air <span class="wg-mono">CONFIG_WIREGUARD=y</span> 零拷贝高速转发）与用户态 <span class="wg-mono">wireguard-go</span> 自动回退。<br>
                        请选择以下任一方式部署离线包 <span class="wg-mono">kano_wireguard.zip</span>：
                    </div>
                    <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
                        <button id="wg_upload_zip_btn" class="btn" style="background:#10b981;color:#fff;font-weight:bold;">📦 上传 kano_wireguard.zip 一键部署</button>
                        <input id="wg_zip_file_input" type="file" accept=".zip" style="display:none;" />
                    </div>
                    <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:4px;">
                        <input id="wg_download_url_input" type="text" value="https://github.com/XiaoLrrr/ufi-tools-wireguard/releases/download/v2.0.2/kano_wireguard.zip" placeholder="或填入 kano_wireguard.zip 直链 URL 在线下载安装" style="flex:1 1 240px;padding:6px 8px;font-size:12px;" />
                        <button id="wg_url_install_btn" class="btn">🌐 URL 在线安装</button>
                    </div>
                </div>
            </div>

            <!-- 已安装主控区 -->
            <div id="wg_main_panel" style="display:none;">
                <!-- 实时状态条 -->
                <div id="wg_status_bar" class="wg-bar"></div>

                <!-- 按钮控制栏 -->
                <div id="wg_action_box" class="wg-bar">
                    <button id="wg_btn_start" class="btn">▶ 启动/重启</button>
                    <button id="wg_btn_stop" class="btn">⏹ 停止</button>
                    <button id="wg_btn_boot" class="btn">开机自启</button>
                    <button id="wg_btn_hotspot" class="btn" title="允许连接随身WiFi热点的设备访问 WireGuard 隧道及出口">热点转发</button>
                    <button id="wg_btn_sfp" class="btn" title="切换展锐硬件转发 /proc/net/sfp/enable，关闭后可避免 TUN 与转发丢包">硬件转发: --</button>
                    <button id="wg_btn_wizard" class="btn">🔑 密钥/配对向导</button>
                    <button id="wg_btn_import" class="btn">📂 导入 .conf</button>
                    <input id="wg_import_file_input" type="file" accept=".conf,.txt" style="display:none;" />
                    <button id="wg_btn_export" class="btn">💾 导出配置</button>
                    <button id="wg_btn_settings" class="btn">⚙ 高级设置</button>
                    <button id="wg_btn_diag" class="btn">🩺 网络诊断</button>
                    <button id="wg_btn_reset_default" class="btn" title="停止隧道、清理路由与防火墙、还原 SFP=1 及默认运行设置（完整保留 wg0.conf）">🔄 恢复默认</button>
                    <button id="wg_btn_upgrade" class="btn" title="上传新版 kano_wireguard.zip 覆盖更新程序（保留现有配置）">⬆ 更新包</button>
                    <button id="wg_btn_uninstall" class="btn" style="background:rgba(239,68,68,0.65);">卸载</button>
                </div>

                <!-- 主体左右双栏 -->
                <ul class="deviceList">
                    <li style="padding:10px;">
                        <div class="wg-grid">
                            <!-- 左栏：配置文件 -->
                            <div class="wg-col">
                                <div class="wg-head">
                                    <div class="wg-head-actions">
                                        <span>📄 配置档案</span>
                                        <select id="wg_profile_select" class="wg-select"></select>
                                        <button id="wg_profile_new" class="wg-mini-btn">+新建</button>
                                        <button id="wg_profile_del" class="wg-mini-btn">删除</button>
                                    </div>
                                    <div class="wg-head-actions">
                                        <button id="wg_tpl_client" class="wg-mini-btn" title="填充客户端子网分流模板">分流模板</button>
                                        <button id="wg_tpl_global" class="wg-mini-btn" title="填充客户端全局出口模板">全局模板</button>
                                        <button id="wg_tpl_server" class="wg-mini-btn" title="填充 U30 Air 服务端模板">服务端模板</button>
                                    </div>
                                </div>
                                <textarea id="wg_conf_editor" class="wg-editor" spellcheck="false" placeholder="在此粘贴标准 WireGuard .conf 配置..."></textarea>
                                <div class="wg-head-actions" style="justify-content:flex-end;">
                                    <button id="wg_btn_validate" class="wg-mini-btn">校验语法</button>
                                    <button id="wg_btn_read_conf" class="wg-mini-btn">重新读取</button>
                                    <button id="wg_btn_save_only" class="wg-mini-btn">仅保存</button>
                                    <button id="wg_btn_save_restart" class="wg-mini-btn" style="background:var(--dark-btn-color-active);">保存并重启</button>
                                </div>
                            </div>

                            <!-- 右栏：Peer 实时状态 / 日志 -->
                            <div class="wg-col">
                                <div class="wg-head">
                                    <div class="wg-head-actions">
                                        <button id="wg_tab_peers" class="wg-mini-btn" style="background:var(--dark-btn-color-active);">📡 节点状态</button>
                                        <button id="wg_tab_log" class="wg-mini-btn">📜 运行日志</button>
                                    </div>
                                    <div class="wg-head-actions">
                                        <button id="wg_btn_refresh_right" class="wg-mini-btn">刷新</button>
                                        <button id="wg_btn_export_log" class="wg-mini-btn">导出日志</button>
                                    </div>
                                </div>
                                <div id="wg_peers_view" class="wg-peers-box">
                                    <div style="opacity:.7;font-size:12px;">等待读取节点状态...</div>
                                </div>
                                <textarea id="wg_log_view" class="wg-log" readonly spellcheck="false" style="display:none;"></textarea>
                            </div>
                        </div>
                    </li>
                </ul>
            </div>
        </div>
    </div>
</div>`;

    anchor.insertAdjacentHTML('afterend', html);

    const $ = (sel) => document.querySelector(`#${ROOT_ID} ${sel}`);
    const installPanel = $('#wg_install_panel');
    const mainPanel = $('#wg_main_panel');
    const statusBar = $('#wg_status_bar');
    const profileSelect = $('#wg_profile_select');
    const confEditor = $('#wg_conf_editor');
    const peersView = $('#wg_peers_view');
    const logView = $('#wg_log_view');

    // 支持编辑器内按 Tab 缩进
    confEditor.addEventListener('keydown', (e) => {
        if (e.key === 'Tab') {
            e.preventDefault();
            const s = confEditor.selectionStart;
            const end = confEditor.selectionEnd;
            confEditor.value = confEditor.value.slice(0, s) + '    ' + confEditor.value.slice(end);
            confEditor.selectionStart = confEditor.selectionEnd = s + 4;
        }
    });

    const loadProfiles = async () => {
        const res = await runShellWithRoot(`${SVC} list_profiles`, 8000);
        if (res.success && res.content) {
            try {
                const parsed = JSON.parse(res.content.trim());
                state.activeProfile = parsed.active || 'wg0';
                state.profiles = Array.isArray(parsed.profiles) && parsed.profiles.length ? parsed.profiles : ['wg0'];
            } catch { }
        }
        profileSelect.innerHTML = state.profiles
            .map(p => `<option value="${esc(p)}" ${p === state.activeProfile ? 'selected' : ''}>${esc(p)}.conf</option>`)
            .join('');
    };

    const loadActiveConf = async () => {
        const p = state.activeProfile || 'wg0';
        const res = await runShellWithRoot(`timeout 3s awk '{print}' "${CONF_DIR}/${p}.conf" 2>/dev/null || echo ""`, 6000);
        if (res.success) {
            confEditor.value = res.content || '';
        }
    };

    const loadLog = async (force = false) => {
        const res = await runShellWithRoot(`timeout 3s tail -n 80 "${LOG_FILE}" 2>/dev/null || echo "暂无日志"`, 6000);
        if (!res.success) return;
        const txt = String(res.content || '暂无日志')
            .replace(/(PrivateKey\s*=\s*)(\S+)/gi, '$1***')
            .replace(/(PresharedKey\s*=\s*)(\S+)/gi, '$1***');
        if (!force && txt === state.lastLogText) return;
        state.lastLogText = txt;
        logView.value = txt;
        logView.scrollTop = logView.scrollHeight;
    };

    const renderStatusAndPeers = (data) => {
        const wg = data?.wg || {};
        const meta = data?.meta || {};
        const probe = data?.probe || {};

        state.running = !!wg.running;
        state.bootEnabled = !!meta.boot_enabled;
        state.hotspotEnabled = !!meta.hotspot_enabled;
        state.sfpState = meta.sfp_state || 'unknown';
        state.lastStatus = data;

        const modeLabel = wg.mode === 'kernel' ? '⚡ 内核态' : (wg.mode === 'userspace' ? '🧸 用户态' : (probe.kernel_wireguard ? '⚡ 支持内核态' : '🧸 用户态'));
        const addrs = (wg.addresses && wg.addresses.length) ? wg.addresses.join(', ') : '-';
        const sfpChipClass = state.sfpState === '1' && state.running ? 'wg-chip wg-chip-warn' : 'wg-chip';
        const sfpText = state.sfpState === '0' ? 'SFP: 已关闭' : (state.sfpState === '1' ? '⚠ SFP: 开启(建议关)' : 'SFP: N/A');

        statusBar.innerHTML = `
            <span class="wg-chip ${state.running ? 'wg-chip-ok' : 'wg-chip-off'}">${state.running ? '🟢 运行中' : '🔴 已停止'}</span>
            <span class="wg-chip wg-chip-info">${modeLabel}</span>
            <span class="wg-chip">配置: ${esc(meta.active_profile || state.activeProfile)}</span>
            <span class="wg-chip wg-mono">IP: ${esc(addrs)}</span>
            ${wg.listen_port ? `<span class="wg-chip wg-mono">UDP:${wg.listen_port}</span>` : ''}
            <span class="wg-chip">↓ ${fmtBytes(wg.total_rx_bytes || 0)} / ↑ ${fmtBytes(wg.total_tx_bytes || 0)}</span>
            <span class="${sfpChipClass}">${sfpText}</span>
            ${meta.ddns_watch_running ? `<span class="wg-chip wg-chip-info">DDNS保活中</span>` : ''}
        `;

        // 同步按钮高亮
        const bootBtn = $('#wg_btn_boot');
        bootBtn.style.background = state.bootEnabled ? 'var(--dark-btn-color-active)' : '';
        bootBtn.textContent = state.bootEnabled ? '已开自启' : '开机自启';

        const hsBtn = $('#wg_btn_hotspot');
        hsBtn.style.background = state.hotspotEnabled ? 'var(--dark-btn-color-active)' : '';
        hsBtn.textContent = state.hotspotEnabled ? '热点转发:开' : '热点转发';

        const sfpBtn = $('#wg_btn_sfp');
        if (state.sfpState === 'unsupported' || state.sfpState === 'unknown') {
            sfpBtn.style.display = 'none';
        } else {
            sfpBtn.style.display = '';
            sfpBtn.textContent = state.sfpState === '0' ? '硬件转发:已关' : '硬件转发:开启';
            sfpBtn.style.background = state.sfpState === '0' ? 'var(--dark-btn-color-active)' : '';
        }

        // 渲染右侧 Peer 卡片
        if (!state.running) {
            peersView.innerHTML = `
                <div style="padding:12px;font-size:12px;opacity:.85;line-height:1.6;">
                    <div>WireGuard 隧道当前未启动。</div>
                    <div style="margin-top:6px;">内核检测：<b>${probe.kernel_wireguard ? '原生支持 CONFIG_WIREGUARD（推荐内核态）' : '内核未内置（自动走 wireguard-go 用户态）'}</b></div>
                    <div>WAN 路由表：<span class="wg-mono">${esc(meta.wan_table || '-')}</span> ｜ LAN 接口：<span class="wg-mono">${esc(meta.lan_iface || '-')}</span></div>
                    <div style="margin-top:6px;opacity:.8;">请在左侧编辑或导入 <b>.conf</b> 配置后点击「保存并重启」。</div>
                </div>`;
            return;
        }

        const peers = Array.isArray(wg.peers) ? wg.peers : [];
        let headHtml = '';
        if (wg.public_key) {
            headHtml = `
                <div class="wg-peer-card" style="background:rgba(56,189,248,0.12);border-color:rgba(56,189,248,0.35);">
                    <div class="wg-peer-row">
                        <span>🔑 本机公钥（点击复制）</span>
                        <span class="wg-mono" style="cursor:pointer;text-decoration:underline;" data-copy="${esc(wg.public_key)}">${esc(wg.public_key)}</span>
                    </div>
                    <div style="font-size:11px;opacity:.8;margin-top:3px;">
                        接口: ${esc(wg.iface || 'wg0')} ｜ MTU: ${wg.mtu || '-'} ｜ FwMark: ${wg.fwmark || 0} ｜ 在线节点: ${wg.online_peers || 0}/${wg.total_peers || peers.length}
                    </div>
                </div>`;
        }

        if (!peers.length) {
            peersView.innerHTML = headHtml + `<div style="opacity:.75;font-size:12px;padding:8px;">当前配置中暂无 [Peer] 节点。</div>`;
        } else {
            const cards = peers.map((p, idx) => {
                const dot = p.online ? '🟢' : (p.last_handshake_unix > 0 ? '🟡' : '⚪');
                const shortKey = p.public_key ? `${p.public_key.slice(0, 12)}...${p.public_key.slice(-6)}` : '-';
                return `
                    <div class="wg-peer-card">
                        <div class="wg-peer-row">
                            <span>${dot} <b>Peer #${idx + 1}</b> ${p.has_preshared_key ? '<span style="font-size:11px;opacity:.75;">[PSK]</span>' : ''}</span>
                            <span class="wg-mono" style="cursor:pointer;opacity:.9;" title="点击复制完整公钥" data-copy="${esc(p.public_key)}">${esc(shortKey)}</span>
                        </div>
                        <div class="wg-mono" style="margin-top:4px;opacity:.9;">Endpoint: ${esc(p.endpoint || '等待对端连入')}</div>
                        <div class="wg-mono" style="opacity:.85;">AllowedIPs: ${esc((p.allowed_ips || []).join(', ') || '-')}</div>
                        <div class="wg-peer-row" style="margin-top:4px;font-size:11.5px;opacity:.9;">
                            <span>握手: ${esc(fmtAgo(p.last_handshake_ago_s, p.last_handshake_unix))}</span>
                            <span>↓ ${fmtBytes(p.rx_bytes)} ｜ ↑ ${fmtBytes(p.tx_bytes)}</span>
                        </div>
                    </div>`;
            }).join('');
            peersView.innerHTML = headHtml + cards;
        }

        peersView.querySelectorAll('[data-copy]').forEach(el => {
            el.onclick = () => copyToClipboard(el.getAttribute('data-copy') || '');
        });
    };

    const refreshStatus = async () => {
        if (!state.installed) return;
        const res = await runShellWithRoot(`${SVC} status_json`, 8000);
        if (res.success && res.content) {
            try {
                const data = JSON.parse(res.content.trim());
                renderStatusAndPeers(data);
            } catch (e) {
                console.warn('[WireGuard] status_json parse failed:', e, res.content);
            }
        }
        if (state.rightTab === 'log') {
            await loadLog();
        }
    };

    // 防重入安全轮询：仅在面板展开且页面可见时运行，杜绝并发堆积
    const stopPolling = () => {
        if (state.pollTimer) {
            clearTimeout(state.pollTimer);
            state.pollTimer = null;
        }
    };

    const scheduleNextPoll = () => {
        stopPolling();
        if (state.destroyed || !state.installed) return;
        const col = document.querySelector('#collapse_kano_wg');
        if (!col || col.dataset.name !== 'open') return;
        state.pollTimer = setTimeout(async () => {
            if (state.destroyed || document.hidden || state.pollingInFlight) {
                scheduleNextPoll();
                return;
            }
            state.pollingInFlight = true;
            try {
                await refreshStatus();
            } finally {
                state.pollingInFlight = false;
                scheduleNextPoll();
            }
        }, 3000);
    };

    const refreshInstallState = async () => {
        const installed = await isInstalled();
        state.installed = installed;
        installPanel.style.display = installed ? 'none' : '';
        mainPanel.style.display = installed ? '' : 'none';
        if (installed) {
            await loadProfiles();
            await Promise.all([loadActiveConf(), refreshStatus()]);
            scheduleNextPoll();
        } else {
            stopPolling();
        }
    };

    // ===== 离线包上传部署 / 更新 =====
    const zipInput = $('#wg_zip_file_input');
    const triggerZipUpload = async () => {
        if (!(await requireRoot())) return;
        if (isWeakToken()) {
            toast('提示：检测到当前使用弱口令，建议尽快在「更改口令」中修改为强口令。', 'orange', 5000);
        }
        zipInput.click();
    };
    $('#wg_upload_zip_btn').onclick = triggerZipUpload;
    $('#wg_btn_upgrade').onclick = triggerZipUpload;

    zipInput.onchange = async (e) => {
        const file = e.target.files?.[0];
        zipInput.value = '';
        if (!file) return;
        try {
            toast(`正在上传 ${file.name} (${fmtBytes(file.size)})...`, '', 8000);
            const tmpZip = '/data/kano_wireguard_pkg.zip';
            await uploadBinaryFileToDevice(file, tmpZip);
            const probeOut = await installFromZipOnDevice(tmpZip);
            toast('WireGuard 组件部署成功！', 'green', 4000);
            console.log('[WireGuard probe]', probeOut);
            await refreshInstallState();
        } catch (err) {
            toast(`部署失败：${err.message || err}`, 'red', 7000);
        }
    };

    // ===== URL 在线下载安装（异步轮询防 100s 超时）=====
    $('#wg_url_install_btn').onclick = async () => {
        if (!(await requireRoot())) return;
        const url = ($('#wg_download_url_input').value || '').trim();
        if (!/^https?:\/\//i.test(url)) {
            return toast('请输入以 http:// 或 https:// 开头的 zip 下载直链', 'red');
        }
        const safeUrl = url.replace(/'/g, '');
        const dlLog = '/data/wg_download.log';
        const tmpZip = '/data/kano_wireguard_pkg.zip';
        await runShellWithRoot(`rm -f "${dlLog}" "${tmpZip}"`);
        const startDl = await runShellWithRoot(
            `nohup sh -c '"${CURL_BIN}" -fSL "${safeUrl}" -o "${tmpZip}" && echo "WG_DL_OK" || echo "WG_DL_FAIL"' > "${dlLog}" 2>&1 &`,
            8000
        );
        if (!startDl.success) return toast('启动下载任务失败', 'red');

        const { el, close } = createFixedToast('wg_dl_toast', `<pre style="white-space:pre-wrap;min-width:260px;">正在后台下载安装包...</pre>`);
        let tries = 0;
        const timer = setInterval(async () => {
            tries++;
            const r = await runShellWithRoot(`tail -n 6 "${dlLog}" 2>/dev/null || echo ""`, 5000);
            const txt = r.content || '';
            if (el) el.innerHTML = `<pre style="white-space:pre-wrap;min-width:260px;">${esc(txt || '下载中...')}</pre>`;
            if (txt.includes('WG_DL_OK')) {
                clearInterval(timer);
                close();
                await runShellWithRoot(`rm -f "${dlLog}"`);
                try {
                    await installFromZipOnDevice(tmpZip);
                    toast('WireGuard 在线安装成功！', 'green', 5000);
                    await refreshInstallState();
                } catch (err) {
                    toast(`安装失败：${err.message || err}`, 'red', 7000);
                }
            } else if (txt.includes('WG_DL_FAIL') || tries >= 180) {
                clearInterval(timer);
                close();
                await runShellWithRoot(`rm -f "${dlLog}" "${tmpZip}"`);
                toast(tries >= 180 ? '下载超时' : '下载失败，请检查链接或网络', 'red', 6000);
            }
        }, 1500);
    };

    // ===== 启停、自启、热点转发、SFP =====
    $('#wg_btn_start').onclick = async () => {
        if (!(await requireRoot())) return;
        toast('正在启动/重启 WireGuard...', '', 4000);
        const res = await runShellWithRoot(`${SVC} restart`, 30000);
        if (!res.success || String(res.content || '').includes('失败')) {
            toast(`启动失败：${esc(res.content || '请查看运行日志')}`, 'red', 7000);
        } else {
            toast(esc(res.content || 'WireGuard 已启动'), 'green', 4000);
        }
        await refreshStatus();
        await loadLog(true);
    };

    $('#wg_btn_stop').onclick = async () => {
        if (!(await requireRoot())) return;
        const res = await runShellWithRoot(`${SVC} stop`, 15000);
        toast(res.success ? (res.content || '已停止') : '停止失败', res.success ? 'pink' : 'red');
        await refreshStatus();
        await loadLog(true);
    };

    $('#wg_btn_boot').onclick = async () => {
        if (!(await requireRoot())) return;
        if (state.bootEnabled) {
            await runShellWithRoot(`sed -i '/kano_wireguard/d' "${BOOT_SH}" 2>/dev/null`);
            toast('已取消开机自启', 'green');
        } else {
            await runShellWithRoot(`
                touch "${BOOT_SH}"
                grep -qxF '${SVC} start' "${BOOT_SH}" || echo '${SVC} start' >> "${BOOT_SH}"
            `);
            toast('已设置开机自启', 'green');
        }
        await refreshStatus();
    };

    $('#wg_btn_hotspot').onclick = async () => {
        if (!(await requireRoot())) return;
        const cmd = state.hotspotEnabled ? `${SVC} disable_ap_access` : `${SVC} enable_ap_access`;
        const res = await runShellWithRoot(cmd, 15000);
        toast(esc(res.content || '已更新热点转发设置'), 'green', 4000);
        await refreshStatus();
    };

    $('#wg_btn_sfp').onclick = async () => {
        if (!(await requireRoot())) return;
        const nextVal = state.sfpState === '0' ? '1' : '0';
        const res = await runShellWithRoot(`${SVC} toggle_sfp ${nextVal}`, 8000);
        toast(esc(res.content || `SFP 已切换为 ${nextVal}`), 'green', 3500);
        await refreshStatus();
    };

    // ===== 配置保存 / 校验 / 多档案 / 模板 / 导入导出 =====
    const saveCurrentConf = async (andRestart) => {
        if (!(await requireRoot())) return;
        const text = confEditor.value;
        if (!text.trim()) return toast('配置内容不能为空', 'red');
        const p = state.activeProfile || 'wg0';
        try {
            toast('正在保存配置...', '', 2500);
            await uploadTextToDevice(text, `${p}.conf`, `${CONF_DIR}/${p}.conf`, '600');
            const vRes = await runShellWithRoot(`${SVC} validate_conf "${CONF_DIR}/${p}.conf"`, 8000);
            if (!vRes.success || String(vRes.content || '').startsWith('第') || String(vRes.content || '').includes('缺少') || String(vRes.content || '').includes('无效')) {
                toast(`已保存，但语法校验未通过：${esc(vRes.content)}`, 'red', 7000);
                return;
            }
            if (andRestart) {
                toast('保存成功，正在重启 WireGuard...', 'green', 3000);
                const r = await runShellWithRoot(`${SVC} restart`, 30000);
                if (!r.success || String(r.content || '').includes('失败')) {
                    toast(`重启失败：${esc(r.content)}`, 'red', 7000);
                } else {
                    toast(esc(r.content || '配置已生效'), 'green', 4000);
                }
                await refreshStatus();
                await loadLog(true);
            } else {
                toast('配置已保存且语法校验通过', 'green', 3000);
            }
        } catch (err) {
            toast(`保存失败：${err.message || err}`, 'red', 6000);
        }
    };

    $('#wg_btn_save_restart').onclick = () => saveCurrentConf(true);
    $('#wg_btn_save_only').onclick = () => saveCurrentConf(false);
    $('#wg_btn_read_conf').onclick = async () => {
        if (!(await requireRoot())) return;
        await loadActiveConf();
        toast('已重新读取配置文件', 'green', 2000);
    };

    $('#wg_btn_validate').onclick = async () => {
        if (!(await requireRoot())) return;
        try {
            await uploadTextToDevice(confEditor.value, 'validate.tmp', `${MOD_DIR}/run/validate.tmp`, '600');
            const r = await runShellWithRoot(`${SVC} validate_conf "${MOD_DIR}/run/validate.tmp"; rm -f "${MOD_DIR}/run/validate.tmp"`, 8000);
            try {
                const parsed = JSON.parse(r.content.trim());
                toast(`✅ 语法正确！公钥: ${parsed.public_key.slice(0, 12)}... ｜ 节点数: ${(parsed.peers || []).length} ｜ 全局路由: ${parsed.has_default_v4 ? '是' : '否'}`, 'green', 5000);
            } catch {
                toast(`❌ 语法错误：${esc(r.content)}`, 'red', 7000);
            }
        } catch (err) {
            toast(`校验失败：${err.message || err}`, 'red', 5000);
        }
    };

    profileSelect.onchange = async () => {
        if (!(await requireRoot())) return;
        const target = profileSelect.value;
        const r = await runShellWithRoot(`${SVC} switch_profile "${target}"`, 8000);
        if (r.success) {
            state.activeProfile = target;
            await loadActiveConf();
            toast(`已切换到 ${target}.conf（点击「保存并重启」生效）`, 'green', 3500);
        } else {
            toast(esc(r.content || '切换失败'), 'red');
        }
    };

    $('#wg_profile_new').onclick = async () => {
        if (!(await requireRoot())) return;
        const name = (window.prompt('请输入新配置名称（仅限字母/数字/下划线/短横线，如 home）：', '') || '').trim().replace(/\.conf$/i, '');
        if (!name) return;
        if (!/^[a-zA-Z0-9_-]{1,32}$/.test(name)) {
            return toast('名称不合法，仅允许字母、数字、下划线和短横线', 'red');
        }
        const tpl = `[Interface]\nPrivateKey = REPLACE_WITH_PRIVATE_KEY\nAddress = 10.66.66.2/24\nMTU = 1380\n\n[Peer]\nPublicKey = REPLACE_WITH_PEER_PUBLIC_KEY\nEndpoint = example.com:51820\nAllowedIPs = 10.66.66.0/24\nPersistentKeepalive = 25\n`;
        try {
            await uploadTextToDevice(tpl, `${name}.conf`, `${CONF_DIR}/${name}.conf`, '600');
            await runShellWithRoot(`${SVC} switch_profile "${name}"`, 8000);
            await loadProfiles();
            await loadActiveConf();
            toast(`已新建并切换到 ${name}.conf`, 'green');
        } catch (err) {
            toast(`新建失败：${err.message || err}`, 'red');
        }
    };

    $('#wg_profile_del').onclick = async () => {
        if (!(await requireRoot())) return;
        const p = state.activeProfile;
        if (p === 'wg0') return toast('默认配置 wg0.conf 不可删除', 'orange');
        if (!window.confirm(`确定删除配置 ${p}.conf 吗？`)) return;
        const r = await runShellWithRoot(`${SVC} delete_profile "${p}"`, 8000);
        toast(esc(r.content || '已删除'), r.success ? 'green' : 'red');
        await loadProfiles();
        await loadActiveConf();
    };

    $('#wg_tpl_client').onclick = () => {
        confEditor.value = `# WireGuard 客户端 - 子网互通模式（仅访问对端局域网，不影响正常上网）\n[Interface]\nPrivateKey = REPLACE_WITH_YOUR_PRIVATE_KEY\nAddress = 10.66.66.2/24\nMTU = 1380\n\n[Peer]\nPublicKey = REPLACE_WITH_SERVER_PUBLIC_KEY\nEndpoint = your.ddns.com:51820\nAllowedIPs = 10.66.66.0/24, 192.168.1.0/24\nPersistentKeepalive = 25\n`;
        toast('已填入客户端分流模板', '', 2000);
    };

    $('#wg_tpl_global').onclick = () => {
        confEditor.value = `# WireGuard 客户端 - 全局出口模式（自动保护 192.168.0.0/24 管理网段不掉后台）\n[Interface]\nPrivateKey = REPLACE_WITH_YOUR_PRIVATE_KEY\nAddress = 10.66.66.2/24\nDNS = 223.5.5.5\nMTU = 1380\n\n[Peer]\nPublicKey = REPLACE_WITH_SERVER_PUBLIC_KEY\nEndpoint = your.vps.ip:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n`;
        toast('已填入客户端全局模板', '', 2000);
    };

    $('#wg_tpl_server').onclick = () => {
        confEditor.value = `# WireGuard 服务端模式（U30 Air 作为节点，支持 IPv6 公网直连或端口映射连入）\n[Interface]\nPrivateKey = REPLACE_WITH_SERVER_PRIVATE_KEY\nAddress = 10.77.77.1/24\nListenPort = 51820\nMTU = 1380\n\n# 客户端 #1（使用「密钥/配对向导」可一键成对生成）\n[Peer]\nPublicKey = REPLACE_WITH_CLIENT_PUBLIC_KEY\nAllowedIPs = 10.77.77.2/32\n`;
        toast('已填入服务端模板', '', 2000);
    };

    // 导入/导出 .conf
    const importInput = $('#wg_import_file_input');
    $('#wg_btn_import').onclick = () => importInput.click();
    importInput.onchange = (e) => {
        const f = e.target.files?.[0];
        importInput.value = '';
        if (!f) return;
        const reader = new FileReader();
        reader.onload = () => {
            confEditor.value = String(reader.result || '');
            toast(`已载入 ${f.name}，请核对后点击「保存并重启」`, 'green', 4000);
        };
        reader.readAsText(f);
    };
    $('#wg_btn_export').onclick = () => {
        downloadTextAsFile(`${state.activeProfile || 'wg0'}.conf`, confEditor.value || '');
        toast('已导出配置文件', 'green', 2000);
    };

    // 右栏视图切换与日志导出
    const tabPeers = $('#wg_tab_peers');
    const tabLog = $('#wg_tab_log');
    const switchRightTab = (tab) => {
        state.rightTab = tab;
        peersView.style.display = tab === 'peers' ? '' : 'none';
        logView.style.display = tab === 'log' ? '' : 'none';
        tabPeers.style.background = tab === 'peers' ? 'var(--dark-btn-color-active)' : '';
        tabLog.style.background = tab === 'log' ? 'var(--dark-btn-color-active)' : '';
        if (tab === 'log') loadLog(true);
        else refreshStatus();
    };
    tabPeers.onclick = () => switchRightTab('peers');
    tabLog.onclick = () => switchRightTab('log');
    $('#wg_btn_refresh_right').onclick = () => {
        if (state.rightTab === 'log') loadLog(true);
        else refreshStatus();
        toast('已刷新', '', 1500);
    };
    $('#wg_btn_export_log').onclick = async () => {
        await loadLog(true);
        downloadTextAsFile(`wireguard_${Date.now()}.log`, logView.value || '');
    };

    // ===== 🔑 密钥与客户端/服务端配对向导弹窗 =====
    $('#wg_btn_wizard').onclick = async () => {
        if (!(await requireRoot())) return;
        const genPair = async () => {
            const r = await runShellWithRoot(`${SVC} genkeypair`, 8000);
            if (!r.success) throw new Error(r.content || '生成密钥失败');
            return JSON.parse(r.content.trim());
        };
        let localK, peerK;
        try {
            toast('正在生成 Curve25519 密钥对...', '', 2000);
            [localK, peerK] = await Promise.all([genPair(), genPair()]);
        } catch (err) {
            return toast(err.message, 'red');
        }

        const cid = 'wg_wiz_' + randId();
        const { el, close } = createFixedToast(cid, `
            <div style="pointer-events:all;width:88vw;max-width:680px;font-size:12px;">
                <div class="title" style="margin:0 0 8px 0;">🔑 WireGuard 密钥与配置配对向导</div>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px;">
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">本机 PrivateKey</div>
                        <input id="${cid}_lpriv" type="text" value="${esc(localK.private_key)}" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">本机 PublicKey（发给对端）</div>
                        <input id="${cid}_lpub" type="text" readonly value="${esc(localK.public_key)}" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">对端 PrivateKey（成对生成用）</div>
                        <input id="${cid}_ppriv" type="text" value="${esc(peerK.private_key)}" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">对端 PublicKey</div>
                        <input id="${cid}_ppub" type="text" readonly value="${esc(peerK.public_key)}" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">预共享密钥 PresharedKey (可选)</div>
                        <input id="${cid}_psk" type="text" value="${esc(localK.preshared_key)}" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">角色模式</div>
                        <select id="${cid}_role" style="width:100%;padding:5px;background:#1e293b;color:#fff;border-radius:6px;border:1px solid skyblue;">
                            <option value="server">U30 Air 做服务端（同时生成对端客户端配置）</option>
                            <option value="client">U30 Air 做客户端（填入已有服务端信息）</option>
                        </select>
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">本机隧道 IP (Address)</div>
                        <input id="${cid}_lip" type="text" value="10.77.77.1/24" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">对端隧道 IP / 允许网段</div>
                        <input id="${cid}_pip" type="text" value="10.77.77.2/32" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">监听端口 / Endpoint 端口</div>
                        <input id="${cid}_port" type="text" value="51820" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                    <div>
                        <div style="opacity:.8;margin-bottom:3px;">公网地址或 DDNS（服务端模式填 U30 公网/IPv6）</div>
                        <input id="${cid}_ep" type="text" placeholder="如 [240a:...]:51820 或 wg.example.com" style="width:100%;padding:5px;box-sizing:border-box;" />
                    </div>
                </div>
                <div style="margin-bottom:8px;">
                    <div style="opacity:.8;margin-bottom:3px;">对端配置预览（可直接复制/下载导入手机或电脑 WireGuard）</div>
                    <textarea id="${cid}_peer_preview" readonly style="width:100%;height:125px;box-sizing:border-box;font-family:monospace;font-size:11.5px;padding:6px;background:#0f172a;color:#93c5fd;border-radius:6px;border:1px solid #334155;"></textarea>
                </div>
                <div style="display:flex;flex-wrap:wrap;gap:6px;justify-content:flex-end;">
                    <button id="${cid}_regen">🎲 重新生成密钥</button>
                    <button id="${cid}_copy_lpub">复制本机公钥</button>
                    <button id="${cid}_dl_peer">💾 下载对端 .conf</button>
                    <button id="${cid}_apply_local" style="background:var(--dark-btn-color-active);">✅ 填入本机编辑器</button>
                    <button id="${cid}_close">关闭</button>
                </div>
            </div>
        `);

        const q = (id) => el.querySelector(`#${cid}_${id}`);
        const buildPairText = () => {
            const role = q('role').value;
            const lpriv = q('lpriv').value.trim();
            const lpub = q('lpub').value.trim();
            const ppriv = q('ppriv').value.trim();
            const ppub = q('ppub').value.trim();
            const psk = q('psk').value.trim();
            const lip = q('lip').value.trim() || '10.77.77.1/24';
            const pip = q('pip').value.trim() || '10.77.77.2/32';
            const port = q('port').value.trim() || '51820';
            let ep = q('ep').value.trim();
            if (ep && !ep.includes(':')) ep = `${ep}:${port}`;
            else if (ep && ep.includes(':') && !ep.startsWith('[') && (ep.match(/:/g) || []).length > 1) ep = `[${ep}]:${port}`;

            const pskLine = psk ? `PresharedKey = ${psk}\n` : '';
            if (role === 'server') {
                const localConf = `[Interface]\nPrivateKey = ${lpriv}\nAddress = ${lip}\nListenPort = ${port}\nMTU = 1380\n\n[Peer]\nPublicKey = ${ppub}\n${pskLine}AllowedIPs = ${pip}\n`;
                const peerAddr = pip.includes('/') ? pip.replace(/\/32$/, '/24') : `${pip}/24`;
                const peerConf = `[Interface]\nPrivateKey = ${ppriv}\nAddress = ${peerAddr}\nMTU = 1380\n\n[Peer]\nPublicKey = ${lpub}\n${pskLine}Endpoint = ${ep || `YOUR_U30_IPV6_OR_DDNS:${port}`}\nAllowedIPs = ${lip.replace(/\.\d+\/\d+$/, '.0/24')}, 192.168.0.0/24\nPersistentKeepalive = 25\n`;
                return { localConf, peerConf };
            } else {
                const localConf = `[Interface]\nPrivateKey = ${lpriv}\nAddress = ${lip}\nMTU = 1380\n\n[Peer]\nPublicKey = ${ppub}\n${pskLine}Endpoint = ${ep || `SERVER_HOST:${port}`}\nAllowedIPs = ${pip}\nPersistentKeepalive = 25\n`;
                const peerConf = `# 请在你的 WireGuard 服务端添加如下 [Peer] 块：\n[Peer]\nPublicKey = ${lpub}\n${pskLine}AllowedIPs = ${lip.replace(/\/\d+$/, '/32')}\n`;
                return { localConf, peerConf };
            }
        };

        const syncPreview = () => {
            q('peer_preview').value = buildPairText().peerConf;
        };
        ['role', 'lpriv', 'ppriv', 'psk', 'lip', 'pip', 'port', 'ep'].forEach(k => {
            q(k).addEventListener('input', syncPreview);
            q(k).addEventListener('change', syncPreview);
        });
        q('role').addEventListener('change', () => {
            if (q('role').value === 'client') {
                q('lip').value = '10.66.66.2/24';
                q('pip').value = '10.66.66.0/24';
            } else {
                q('lip').value = '10.77.77.1/24';
                q('pip').value = '10.77.77.2/32';
            }
            syncPreview();
        });
        syncPreview();

        q('regen').onclick = async () => {
            try {
                const [nk1, nk2] = await Promise.all([genPair(), genPair()]);
                q('lpriv').value = nk1.private_key;
                q('lpub').value = nk1.public_key;
                q('ppriv').value = nk2.private_key;
                q('ppub').value = nk2.public_key;
                q('psk').value = nk1.preshared_key;
                syncPreview();
                toast('已重新生成密钥对', 'green', 2000);
            } catch (err) {
                toast(err.message, 'red');
            }
        };
        q('copy_lpub').onclick = () => copyToClipboard(q('lpub').value.trim());
        q('dl_peer').onclick = () => {
            downloadTextAsFile('wg_peer_client.conf', buildPairText().peerConf);
            toast('已导出对端配置文件', 'green', 2000);
        };
        q('apply_local').onclick = () => {
            confEditor.value = buildPairText().localConf;
            close();
            toast('已填入本机配置编辑器，请确认后点击「保存并重启」', 'green', 4000);
        };
        q('close').onclick = () => close();
    };

    // ===== ⚙ 高级设置弹窗 =====
    $('#wg_btn_settings').onclick = async () => {
        if (!(await requireRoot())) return;
        const m = state.lastStatus?.meta || {};
        const cid = 'wg_set_' + randId();
        const { el, close } = createFixedToast(cid, `
            <div style="pointer-events:all;width:85vw;max-width:460px;font-size:12px;">
                <div class="title" style="margin:0 0 10px 0;">⚙ WireGuard 高级设置</div>
                <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:10px;">
                    <label style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                        <span>数据面模式</span>
                        <select id="${cid}_mode" style="padding:4px 8px;background:#1e293b;color:#fff;border-radius:6px;border:1px solid skyblue;">
                            <option value="auto" ${(m.wg_mode || 'auto') === 'auto' ? 'selected' : ''}>auto (内核态优先，自动回退)</option>
                            <option value="kernel" ${m.wg_mode === 'kernel' ? 'selected' : ''}>kernel (强制内核态)</option>
                            <option value="userspace" ${m.wg_mode === 'userspace' ? 'selected' : ''}>userspace (强制 wireguard-go)</option>
                        </select>
                    </label>
                    <label style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                        <span>默认 MTU (配置未指定时)</span>
                        <input id="${cid}_mtu" type="number" min="1200" max="1500" value="${esc(m.default_mtu || '1280')}" style="width:110px;padding:4px 6px;" />
                    </label>
                    <label style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                        <span>DDNS 保活检查间隔 (秒)</span>
                        <input id="${cid}_ddns_int" type="number" min="15" max="3600" value="${esc(m.ddns_interval || '60')}" style="width:110px;padding:4px 6px;" />
                    </label>
                    <label style="display:flex;align-items:center;gap:6px;"><input id="${cid}_sfp" type="checkbox" ${m.disable_sfp_on_start !== false ? 'checked' : ''} /> 启动时自动关闭展锐硬件转发 (SFP=0)</label>
                    <label style="display:flex;align-items:center;gap:6px;"><input id="${cid}_inbound" type="checkbox" ${m.allow_inbound_port !== false ? 'checked' : ''} /> 服务端模式自动放行 ListenPort UDP 入站 (IPv4/IPv6)</label>
                    <label style="display:flex;align-items:center;gap:6px;"><input id="${cid}_ddns" type="checkbox" ${m.ddns_watch !== false ? 'checked' : ''} /> 启用域名 Endpoint 失联自动重解析 (DDNS保活)</label>
                    <label style="display:flex;align-items:center;gap:6px;"><input id="${cid}_dnsred" type="checkbox" ${m.hotspot_dns_redirect !== false ? 'checked' : ''} /> 热点 DNS 重定向至隧道 DNS（防污染 / 适配 OpenClash Fake-IP）</label>
                    <label style="display:flex;align-items:center;gap:6px;"><input id="${cid}_blockv6" type="checkbox" ${m.block_hotspot_ipv6 !== false ? 'checked' : ''} /> 全局 IPv4 出口模式下阻断热点 IPv6 绕行泄露</label>
                    <label style="display:flex;align-items:center;gap:6px;"><input id="${cid}_v6def" type="checkbox" ${m.ipv6_default_route === true ? 'checked' : ''} /> 启用 IPv6 隧道默认路由 ::/0（仅双栈隧道需要）</label>
                    <label style="display:flex;align-items:center;gap:6px;"><input id="${cid}_nosnat" type="checkbox" ${m.disable_snat === true ? 'checked' : ''} /> 禁用热点转发 SNAT (仅 Site-to-Site 双向路由需要)</label>
                </div>
                <div style="display:flex;gap:8px;justify-content:flex-end;">
                    <button id="${cid}_reset">恢复默认参数</button>
                    <button id="${cid}_save" style="background:var(--dark-btn-color-active);">保存设置</button>
                    <button id="${cid}_close">取消</button>
                </div>
            </div>
        `);
        const q = (id) => el.querySelector(`#${cid}_${id}`);
        q('close').onclick = () => close();
        q('reset').onclick = () => {
            q('mode').value = 'auto';
            q('mtu').value = '1280';
            q('ddns_int').value = '60';
            q('sfp').checked = true;
            q('inbound').checked = true;
            q('ddns').checked = true;
            q('dnsred').checked = true;
            q('blockv6').checked = true;
            q('v6def').checked = false;
            q('nosnat').checked = false;
            toast('已还原为默认参数，点击「保存设置」生效', 'green', 2500);
        };
        q('save').onclick = async () => {
            const mtuVal = Math.max(1200, Math.min(1500, parseInt(q('mtu').value, 10) || 1280));
            const ddnsInt = Math.max(15, Math.min(3600, parseInt(q('ddns_int').value, 10) || 60));
            const content = [
                `WG_MODE="${q('mode').value}"`,
                `WG_IFACE="wg0"`,
                `DEFAULT_MTU="${mtuVal}"`,
                `WG_TABLE="51820"`,
                `WG_FWMARK="51820"`,
                `DISABLE_SFP_ON_START="${q('sfp').checked ? 'true' : 'false'}"`,
                `DISABLE_SNAT="${q('nosnat').checked ? 'true' : 'false'}"`,
                `HOTSPOT_DNS_REDIRECT="${q('dnsred').checked ? 'true' : 'false'}"`,
                `IPV6_DEFAULT_ROUTE="${q('v6def').checked ? 'true' : 'false'}"`,
                `BLOCK_HOTSPOT_IPV6="${q('blockv6').checked ? 'true' : 'false'}"`,
                `ALLOW_INBOUND_PORT="${q('inbound').checked ? 'true' : 'false'}"`,
                `DDNS_WATCH="${q('ddns').checked ? 'true' : 'false'}"`,
                `DDNS_INTERVAL="${ddnsInt}"`,
                `DDNS_STALE_SEC="180"`,
                '',
            ].join('\n');
            try {
                await uploadTextToDevice(content, 'settings.conf', SETTINGS_FILE, '644');
                toast('高级设置已保存，重启 WireGuard 后生效', 'green', 3500);
                close();
                await refreshStatus();
            } catch (err) {
                toast(`保存失败：${err.message || err}`, 'red');
            }
        };
    };

    // ===== 🩺 网络诊断弹窗 =====
    $('#wg_btn_diag').onclick = async () => {
        if (!(await requireRoot())) return;
        const cid = 'wg_diag_' + randId();
        const { el, close } = createFixedToast(cid, `
            <div style="pointer-events:all;width:88vw;max-width:740px;font-size:12px;">
                <div class="title" style="margin:0 0 8px 0;">🩺 WireGuard 网络与路由诊断</div>
                <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px;">
                    <input id="${cid}_target" type="text" placeholder="输入对端隧道 IP 或域名，如 10.66.66.1" style="flex:1 1 200px;padding:6px;" />
                    <button id="${cid}_ping">Ping 测试</button>
                    <button id="${cid}_full" style="background:var(--dark-btn-color-active);">拉取完整诊断快照</button>
                </div>
                <pre id="${cid}_out" style="margin:0 0 8px 0;max-height:380px;min-height:140px;overflow:auto;background:#000;color:#4ade80;padding:8px;border-radius:6px;font-family:monospace;font-size:11.5px;white-space:pre-wrap;word-break:break-all;">点击上方按钮执行诊断...</pre>
                <div style="text-align:right;"><button id="${cid}_close">关闭</button></div>
            </div>
        `);
        const q = (id) => el.querySelector(`#${cid}_${id}`);
        q('close').onclick = () => close();
        q('full').onclick = async () => {
            q('out').textContent = '正在采集内核、接口、ip rule、路由表与防火墙规则...';
            const r = await runShellWithRoot(`${SVC} diag`, 15000);
            q('out').textContent = r.content || '无输出';
        };
        const runPing = async () => {
            const tgt = q('target').value.trim().replace(/[^a-zA-Z0-9.:_-]/g, '');
            if (!tgt) return toast('请输入有效的 IP 或域名', 'red');
            q('out').textContent = `正在通过 WireGuard Ping ${tgt} (4 个包)...`;
            const r = await runShellWithRoot(`${SVC} ping "${tgt}"`, 20000);
            q('out').textContent = r.content || 'Ping 无输出';
        };
        q('ping').onclick = runPing;
        q('target').addEventListener('keypress', (e) => { if (e.key === 'Enter') runPing(); });
    };

    // ===== 恢复默认设置（保留 wg0.conf）=====
    $('#wg_btn_reset_default').onclick = async () => {
        if (!(await requireRoot())) return;
        const ok = window.confirm(
            '确定恢复 WireGuard 默认设置吗？\n\n' +
            '• 停止当前隧道并清理策略路由与防火墙规则\n' +
            '• 关闭开机自启与热点转发，恢复系统硬件转发 (SFP=1)\n' +
            '• 重置「高级设置」所有参数为默认值\n' +
            '• 现有的 wg0.conf（及所有配置档案）将完整保留'
        );
        if (!ok) return;
        toast('正在恢复默认设置（保留 wg0.conf）...', '', 4000);
        const res = await runShellWithRoot(`${SVC} reset_defaults`, 20000);
        if (res.success) {
            toast(esc(res.content || '已恢复默认设置，wg0.conf 已保留'), 'green', 4500);
        } else {
            toast(`恢复默认失败：${esc(res.content || '请查看运行日志')}`, 'red', 6000);
        }
        await loadProfiles();
        await Promise.all([loadActiveConf(), refreshStatus()]);
        await loadLog(true);
    };

    // ===== 卸载（3次确认）=====
    let uninstallClicks = 0;
    let uninstallResetTimer = null;
    $('#wg_btn_uninstall').onclick = async () => {
        if (!(await requireRoot())) return;
        uninstallClicks++;
        if (uninstallResetTimer) clearTimeout(uninstallResetTimer);
        uninstallResetTimer = setTimeout(() => { uninstallClicks = 0; }, 3000);
        if (uninstallClicks < 3) {
            return toast(`再点击 ${3 - uninstallClicks} 次确认彻底卸载 WireGuard`, 'orange', 2500);
        }
        uninstallClicks = 0;
        toast('正在停止并卸载 WireGuard...', 'red', 4000);
        await runShellWithRoot(`${SVC} stop 2>/dev/null || true`, 15000);
        await runShellWithRoot(`rm -rf "${MOD_DIR}" && sed -i '/kano_wireguard/d' "${BOOT_SH}" 2>/dev/null`, 15000);
        toast('WireGuard 已彻底卸载', 'green', 4000);
        confEditor.value = '';
        logView.value = '';
        await refreshInstallState();
    };

    // ===== 初始化折叠系统与生命周期清理 =====
    if (typeof collapseGen === 'function') {
        collapseGen('#collapse_wg_btn', '#collapse_kano_wg', COLLAPSE_KEY, (newVal) => {
            if (newVal === 'open') {
                refreshInstallState();
            } else {
                stopPolling();
            }
        });
    }

    const onVisibilityChange = () => {
        if (!document.hidden && state.installed) {
            const col = document.querySelector('#collapse_kano_wg');
            if (col && col.dataset.name === 'open') {
                refreshStatus();
                scheduleNextPoll();
            }
        } else {
            stopPolling();
        }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    window.__KANO_WG_CLEANUP__ = () => {
        state.destroyed = true;
        stopPolling();
        document.removeEventListener('visibilitychange', onVisibilityChange);
    };
    window.addEventListener('beforeunload', window.__KANO_WG_CLEANUP__);

    // 若上次折叠状态为展开，自动加载一次
    if (localStorage.getItem(COLLAPSE_KEY) === 'open') {
        await refreshInstallState();
    } else {
        // 延迟轻量探测一次，仅用于就绪状态
        setTimeout(() => {
            const col = document.querySelector('#collapse_kano_wg');
            if (col && col.dataset.name === 'open') refreshInstallState();
        }, 800);
    }
})();
//</script>
