//<script>
(() => {
    const PLUGIN_ID = 'KANO_WG_PANEL';
    const MODULE_DIR = '/data/kano_wireguard';
    const SVC = `${MODULE_DIR}/service.sh`;
    const BOOT_SH = '/sdcard/ufi_tools_boot.sh';
    const DEFAULT_ZIP_URL = 'https://github.com/XiaoLrrr/ufi-tools-wireguard/releases/latest/download/kano_wireguard.zip';
    const GH_PROXY_PREFIX = 'https://gh-proxy.com/';

    const oldPanel = document.getElementById(PLUGIN_ID);
    if (oldPanel) oldPanel.remove();

    let pollTimer = null;
    let activeTab = 'peers'; // 'peers' | 'log'
    let currentState = null;
    let currentConfPath = `${MODULE_DIR}/conf/wg0.conf`;
    let uninstallClicks = 0;
    let uninstallResetTimer = null;
    let isBusy = false;

    const toast = (msg, color = '', duration = 3500) => {
        if (typeof createToast === 'function') {
            createToast(msg, color, duration);
        } else {
            console.log('[WG]', msg);
        }
    };

    const escapeHtml = (str) => String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');

    const formatBytes = (bytes) => {
        const n = Number(bytes) || 0;
        if (n < 1024) return `${n} B`;
        if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
        if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
        return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
    };

    const formatAgo = (sec) => {
        if (sec === undefined || sec === null || sec < 0) return '尚未握手';
        if (sec < 60) return `${sec} 秒前`;
        if (sec < 3600) return `${Math.floor(sec / 60)} 分 ${sec % 60} 秒前`;
        return `${Math.floor(sec / 3600)} 小时 ${Math.floor((sec % 3600) / 60)} 分前`;
    };

    const shortKey = (k) => {
        if (!k || k.length < 16) return k || '-';
        return `${k.slice(0, 10)}...${k.slice(-6)}`;
    };

    const isWeakToken = () => {
        try {
            if (typeof SHA256 === 'function' && typeof KANO_TOKEN === 'string' && KANO_TOKEN) {
                const weak = ['admin', 'password', '666', '6666', '12345', '123456', '1234567', '12345678', '123456789', '1234567890', 'root'];
                const cur = KANO_TOKEN.toUpperCase();
                return weak.some(w => SHA256(w).toUpperCase() === cur);
            }
        } catch {}
        return false;
    };

    const checkRoot = async () => {
        try {
            const res = await runShellWithRoot('whoami', 8000);
            return !!(res && res.success && res.content && res.content.includes('root'));
        } catch {
            return false;
        }
    };

    const checkInstalled = async () => {
        try {
            const res = await runShellWithRoot(`test -f ${SVC} && test -f ${MODULE_DIR}/bin/wg-ufi && echo YES || echo NO`, 8000);
            return !!(res && res.content && res.content.includes('YES'));
        } catch {
            return false;
        }
    };

    const uploadTextFileToDevice = async (content, filename, targetPath, chmodMode = '600') => {
        const clean = content.replace(/\r\n/g, '\n');
        const file = new File([clean], filename, { type: 'text/plain' });
        const formData = new FormData();
        formData.append('file', file);

        const resp = await fetch(`${KANO_baseURL}/upload_img`, {
            method: 'POST',
            headers: common_headers,
            body: formData,
        });
        const res = await resp.json();
        if (!res || !res.url) {
            throw new Error(res?.error || 'upload_img 上传失败');
        }
        const uploadedPath = `/data/data/com.minikano.f50_sms/files${res.url}`;
        const mv = await runShellWithRoot(`
            mkdir -p "$(dirname '${targetPath}')" &&
            mv '${uploadedPath}' '${targetPath}' &&
            chmod ${chmodMode} '${targetPath}' &&
            sed -i 's/\\r$//' '${targetPath}'
        `, 15000);
        if (!mv || !mv.success) {
            throw new Error(mv?.content || '写入目标路径失败');
        }
    };

    const deployUploadedZip = async (zipFile) => {
        if (isBusy) return;
        if (!(await checkRoot())) return toast('未开启 UFI-TOOLS「高级功能」，无法部署！', 'red', 5000);
        isBusy = true;
        try {
            toast('正在上传离线包 kano_wireguard.zip ...', 'blue', 4000);
            const formData = new FormData();
            formData.append('file', zipFile, 'kano_wireguard.zip');
            const resp = await fetch(`${KANO_baseURL}/upload_img`, {
                method: 'POST',
                headers: common_headers,
                body: formData,
            });
            const up = await resp.json();
            if (!up || !up.url) throw new Error(up?.error || '上传失败');

            const srcZip = `/data/data/com.minikano.f50_sms/files${up.url}`;
            toast('正在解压并初始化 /data/kano_wireguard ...', 'blue', 4000);
            const installCmd = `
                mkdir -p /data/kano_wireguard_tmp &&
                rm -rf /data/kano_wireguard_tmp/* &&
                unzip -o '${srcZip}' -d /data/kano_wireguard_tmp &&
                rm -f '${srcZip}' &&
                mkdir -p ${MODULE_DIR}/bin ${MODULE_DIR}/conf/profiles ${MODULE_DIR}/flag ${MODULE_DIR}/run &&
                SRC_DIR=/data/kano_wireguard_tmp &&
                [ -d /data/kano_wireguard_tmp/kano_wireguard ] && SRC_DIR=/data/kano_wireguard_tmp/kano_wireguard ;
                cp -f "$SRC_DIR/bin/wg-ufi" ${MODULE_DIR}/bin/wg-ufi &&
                cp -f "$SRC_DIR/service.sh" ${SVC} &&
                if [ ! -f ${MODULE_DIR}/settings.conf ] && [ -f "$SRC_DIR/settings.conf" ]; then cp -f "$SRC_DIR/settings.conf" ${MODULE_DIR}/settings.conf; fi &&
                if [ ! -f ${MODULE_DIR}/conf/wg0.conf ] && [ -f "$SRC_DIR/conf/wg0.conf.example" ]; then cp -f "$SRC_DIR/conf/wg0.conf.example" ${MODULE_DIR}/conf/wg0.conf; fi &&
                chmod 755 ${MODULE_DIR}/bin/wg-ufi ${SVC} &&
                chmod 600 ${MODULE_DIR}/conf/wg0.conf 2>/dev/null || true &&
                sed -i 's/\\r$//' ${SVC} ${MODULE_DIR}/settings.conf 2>/dev/null || true &&
                touch ${MODULE_DIR}/flag/enableHotspotAccess &&
                rm -rf /data/kano_wireguard_tmp &&
                ${SVC} probe
            `;
            const res = await runShellWithRoot(installCmd, 60000);
            if (!res || !res.success) {
                throw new Error(res?.content || '解压安装失败');
            }
            toast('WireGuard 离线包部署成功！默认已启用热点转发，请填写 OpenWrt 配置后启动。', 'green', 6000);
            await refreshAll(true);
        } catch (e) {
            toast(`离线部署失败: ${e.message || e}`, 'red', 6000);
        } finally {
            isBusy = false;
        }
    };

    const deployOnlineZip = async (url) => {
        if (isBusy) return;
        if (!(await checkRoot())) return toast('未开启 UFI-TOOLS「高级功能」，无法安装！', 'red', 5000);
        if (!url || !/^https?:\/\//i.test(url.trim())) {
            return toast('请输入有效的 http(s) 下载链接', 'red', 4000);
        }
        isBusy = true;
        const safeUrl = url.trim().replace(/'/g, '');
        const logPath = '/data/wg_download.log';
        const zipPath = '/data/kano_wireguard.zip';

        let fixedToast = null;
        let pollDL = null;
        try {
            if (isWeakToken()) {
                toast('提示：检测到默认弱口令，建议在 UFI-TOOLS 中修改更复杂的后台口令。', 'orange', 5000);
            }
            toast('开始后台下载 WireGuard 安装包...', 'blue', 3000);
            const startDL = await runShellWithRoot(`
                rm -f ${logPath} ${zipPath}
                (/data/data/com.minikano.f50_sms/files/curl -fSL --connect-timeout 15 --max-time 300 '${safeUrl}' -o ${zipPath} --write-out "\\nDOWNLOAD_OK %{size_download}\\n" > ${logPath} 2>&1 || echo "\\nDOWNLOAD_FAIL\\n" >> ${logPath}) &
            `, 15000);
            if (!startDL || !startDL.success) throw new Error('启动下载任务失败');

            if (typeof createFixedToast === 'function') {
                fixedToast = createFixedToast('kano_wg_dl_toast', '<pre style="white-space:pre-wrap;min-width:280px;margin:0;">正在连接下载源...</pre>', '');
            }

            let status = 'pending';
            for (let i = 0; i < 300; i++) {
                await new Promise(r => setTimeout(r, 1000));
                const dlog = await runShellWithRoot(`tail -n 6 ${logPath} 2>/dev/null`, 5000);
                const txt = (dlog && dlog.content) ? dlog.content : '';
                if (fixedToast && fixedToast.el) {
                    fixedToast.el.innerHTML = `<pre style="white-space:pre-wrap;min-width:280px;margin:0;font-size:12px;">${escapeHtml(txt || '下载中...')}</pre>`;
                }
                if (txt.includes('DOWNLOAD_OK')) {
                    status = 'ok';
                    break;
                }
                if (txt.includes('DOWNLOAD_FAIL')) {
                    status = 'fail';
                    break;
                }
            }

            if (fixedToast && fixedToast.close) fixedToast.close();
            await runShellWithRoot(`rm -f ${logPath}`, 5000);

            if (status !== 'ok') {
                throw new Error(status === 'fail' ? '下载失败，请尝试切换「GitHub 镜像加速」或使用离线包上传' : '下载超时');
            }

            toast('下载完成，正在解压并安装...', 'blue', 4000);
            const unzipRes = await runShellWithRoot(`
                mkdir -p /data/kano_wireguard_tmp &&
                rm -rf /data/kano_wireguard_tmp/* &&
                unzip -o ${zipPath} -d /data/kano_wireguard_tmp &&
                rm -f ${zipPath} &&
                mkdir -p ${MODULE_DIR}/bin ${MODULE_DIR}/conf/profiles ${MODULE_DIR}/flag ${MODULE_DIR}/run &&
                SRC_DIR=/data/kano_wireguard_tmp &&
                [ -d /data/kano_wireguard_tmp/kano_wireguard ] && SRC_DIR=/data/kano_wireguard_tmp/kano_wireguard ;
                cp -f "$SRC_DIR/bin/wg-ufi" ${MODULE_DIR}/bin/wg-ufi &&
                cp -f "$SRC_DIR/service.sh" ${SVC} &&
                if [ ! -f ${MODULE_DIR}/settings.conf ] && [ -f "$SRC_DIR/settings.conf" ]; then cp -f "$SRC_DIR/settings.conf" ${MODULE_DIR}/settings.conf; fi &&
                if [ ! -f ${MODULE_DIR}/conf/wg0.conf ] && [ -f "$SRC_DIR/conf/wg0.conf.example" ]; then cp -f "$SRC_DIR/conf/wg0.conf.example" ${MODULE_DIR}/conf/wg0.conf; fi &&
                chmod 755 ${MODULE_DIR}/bin/wg-ufi ${SVC} &&
                chmod 600 ${MODULE_DIR}/conf/wg0.conf 2>/dev/null || true &&
                sed -i 's/\\r$//' ${SVC} ${MODULE_DIR}/settings.conf 2>/dev/null || true &&
                touch ${MODULE_DIR}/flag/enableHotspotAccess &&
                rm -rf /data/kano_wireguard_tmp &&
                ${SVC} probe
            `, 60000);
            if (!unzipRes || !unzipRes.success) throw new Error(unzipRes?.content || '解压安装失败');

            toast('WireGuard 安装成功！请填入 OpenWrt 客户端配置并启动。', 'green', 6000);
            await refreshAll(true);
        } catch (e) {
            if (fixedToast && fixedToast.close) fixedToast.close();
            toast(`在线安装失败: ${e.message || e}`, 'red', 7000);
        } finally {
            if (pollDL) clearInterval(pollDL);
            isBusy = false;
        }
    };

    const loadProfiles = async () => {
        const sel = document.getElementById('KANO_WG_PROFILE_SEL');
        if (!sel) return;
        const [listRes, pathRes] = await Promise.all([
            runShellWithRoot(`${SVC} list_profiles`, 8000),
            runShellWithRoot(`${SVC} active_conf_path`, 8000),
        ]);
        if (pathRes && pathRes.success && pathRes.content) {
            currentConfPath = pathRes.content.trim();
        }
        const names = (listRes?.content || 'wg0').split('\n').map(s => s.trim()).filter(Boolean);
        const activeName = currentState?.active_profile || 'wg0';
        sel.innerHTML = names.map(n => `<option value="${escapeHtml(n)}" ${n === activeName ? 'selected' : ''}>${escapeHtml(n)}.conf</option>`).join('');
    };

    const loadConfigText = async () => {
        const ta = document.getElementById('KANO_WG_CONF_EDITOR');
        if (!ta) return;
        const pathRes = await runShellWithRoot(`${SVC} active_conf_path`, 8000);
        if (pathRes && pathRes.success && pathRes.content) {
            currentConfPath = pathRes.content.trim();
        }
        const res = await runShellWithRoot(`timeout 3s cat '${currentConfPath}' 2>/dev/null || true`, 8000);
        if (res && res.success) {
            ta.value = res.content || '';
        }
    };

    const saveSettingsPatch = async (patch) => {
        const res = await runShellWithRoot(`cat ${MODULE_DIR}/settings.conf 2>/dev/null || true`, 8000);
        let text = (res && res.content) ? res.content : '';
        Object.entries(patch).forEach(([key, val]) => {
            const line = `${key}="${String(val).replace(/"/g, '')}"`;
            const re = new RegExp(`^${key}=.*$`, 'm');
            if (re.test(text)) {
                text = text.replace(re, line);
            } else {
                text = text.trimEnd() + `\n${line}\n`;
            }
        });
        await uploadTextFileToDevice(text, 'settings.conf', `${MODULE_DIR}/settings.conf`, '644');
    };

    const renderStatusBar = (st) => {
        const bar = document.getElementById('KANO_WG_STATUS_BAR');
        if (!bar || !st) return;
        const wg = st.wg || {};
        const running = !!wg.running;
        const modeMap = {
            kernel: '⚡ 内核原生',
            userspace: '🧸 用户态 TUN',
            stopped: '已停止',
        };
        const routeMap = {
            auto: '跟随配置',
            subnet: '仅内网分流',
            global: '全局出口',
        };
        const ips = (wg.addresses && wg.addresses.length) ? wg.addresses.join(', ') : '-';
        const sfpWarn = (st.sfp_enable === '1' && running)
            ? `<span class="kwg-badge kwg-warn">⚠ SFP硬件转发=1(建议关闭)</span>`
            : `<span class="kwg-badge">SFP: ${escapeHtml(st.sfp_enable)}</span>`;

        bar.innerHTML = `
            <span class="kwg-badge ${running ? 'kwg-ok' : 'kwg-off'}">${running ? '🟢 运行中' : '🔴 已停止'}</span>
            <span class="kwg-badge">${modeMap[wg.mode] || escapeHtml(wg.mode || '未知')}</span>
            <span class="kwg-badge">路由: ${routeMap[st.route_mode] || escapeHtml(st.route_mode)}</span>
            <span class="kwg-badge">IP: ${escapeHtml(ips)}</span>
            <span class="kwg-badge">WAN: ${escapeHtml(st.wan_table || '-')} / LAN: ${escapeHtml(st.ap_iface || '-')}</span>
            ${sfpWarn}
            <span class="kwg-badge">↓ ${formatBytes(wg.total_rx_bytes)} / ↑ ${formatBytes(wg.total_tx_bytes)}</span>
        `;

        // Sync toggle buttons & quick settings UI
        const natBtn = document.getElementById('KANO_WG_BTN_NAT');
        if (natBtn) natBtn.style.background = st.hotspot_enabled ? 'var(--dark-btn-color-active)' : '';

        const bootBtn = document.getElementById('KANO_WG_BTN_BOOT');
        if (bootBtn) {
            bootBtn.style.background = st.boot_enabled ? 'var(--dark-btn-color-active)' : '';
            bootBtn.textContent = st.boot_enabled ? '已开启自启' : '开机自启';
        }

        const sfpBtn = document.getElementById('KANO_WG_BTN_SFP');
        if (sfpBtn) {
            sfpBtn.textContent = st.sfp_enable === '0' ? 'SFP已关' : '关闭SFP';
            sfpBtn.style.background = st.sfp_enable === '0' ? 'var(--dark-btn-color-active)' : '';
        }

        const rmSel = document.getElementById('KANO_WG_ROUTE_MODE');
        if (rmSel && document.activeElement !== rmSel) rmSel.value = st.route_mode || 'auto';

        const snatChk = document.getElementById('KANO_WG_OPT_SNAT');
        if (snatChk) snatChk.checked = !!st.snat_enabled;

        const ddnsChk = document.getElementById('KANO_WG_OPT_DDNS');
        if (ddnsChk) ddnsChk.checked = !!st.ddns_watch;

        const prefSel = document.getElementById('KANO_WG_OPT_PREFER');
        if (prefSel && document.activeElement !== prefSel) prefSel.value = st.endpoint_prefer || 'auto';

        const subInput = document.getElementById('KANO_WG_OPT_SUBNETS');
        if (subInput && document.activeElement !== subInput) subInput.value = st.subnet_cidrs || '';
    };

    const renderPeers = (st) => {
        const box = document.getElementById('KANO_WG_PEERS_VIEW');
        if (!box) return;
        const wg = st?.wg || {};
        const peers = wg.peers || [];
        if (!wg.running) {
            box.innerHTML = `<div class="kwg-empty">WireGuard 当前未启动。在左侧填入 OpenWrt 客户端配置并点击「保存并重启」或「启动/重启」。</div>`;
            return;
        }
        if (peers.length === 0) {
            box.innerHTML = `<div class="kwg-empty">接口已启动，但尚未配置任何 [Peer]。</div>`;
            return;
        }
        box.innerHTML = peers.map((p, idx) => {
            const dot = p.connected ? '🟢' : (p.last_handshake_ago_sec >= 0 ? '🟠' : '⚪');
            const hsColor = p.connected ? '#4ade80' : (p.last_handshake_ago_sec >= 0 ? '#fbbf24' : '#9ca3af');
            return `
                <div class="kwg-peer-card">
                    <div class="kwg-peer-head">
                        <span>${dot} <strong>Peer #${idx + 1}</strong> <code>${escapeHtml(shortKey(p.public_key))}</code></span>
                        <span style="color:${hsColor};font-size:12px;">握手: ${escapeHtml(formatAgo(p.last_handshake_ago_sec))}</span>
                    </div>
                    <div class="kwg-peer-row"><span>对端地址:</span><code>${escapeHtml(p.endpoint || '(待连接)')}</code></div>
                    <div class="kwg-peer-row"><span>路由网段:</span><code>${escapeHtml((p.allowed_ips || []).join(', ') || '-')}</code></div>
                    <div class="kwg-peer-row">
                        <span>流量统计:</span>
                        <span>↓ ${formatBytes(p.rx_bytes)} &nbsp;|&nbsp; ↑ ${formatBytes(p.tx_bytes)} ${p.keepalive_sec ? `&nbsp;|&nbsp; 心跳 ${p.keepalive_sec}s` : ''} ${p.preshared_key_set ? '&nbsp;|&nbsp; 🔐PSK' : ''}</span>
                    </div>
                </div>
            `;
        }).join('');
    };

    const refreshLog = async () => {
        const logEl = document.getElementById('KANO_WG_LOG_VIEW');
        if (!logEl) return;
        const res = await runShellWithRoot(`tail -n 80 ${MODULE_DIR}/wireguard.log 2>/dev/null || echo "(暂无日志)"`, 8000);
        const safe = (res?.content || '').replace(/(PrivateKey|PresharedKey)\s*=\s*\S+/gi, '$1 = ***REDACTED***');
        if (logEl.value !== safe) {
            logEl.value = safe;
            logEl.scrollTop = logEl.scrollHeight;
        }
    };

    const pollOnce = async () => {
        try {
            const res = await runShellWithRoot(`${SVC} status_json`, 10000);
            if (res && res.success && res.content) {
                const startIdx = res.content.indexOf('{');
                if (startIdx >= 0) {
                    currentState = JSON.parse(res.content.slice(startIdx));
                    renderStatusBar(currentState);
                    if (activeTab === 'peers') {
                        renderPeers(currentState);
                    }
                }
            }
            if (activeTab === 'log') {
                await refreshLog();
            }
        } catch (e) {
            console.warn('[WG poll]', e);
        }
    };

    const startPolling = () => {
        stopPolling();
        pollOnce();
        pollTimer = setInterval(pollOnce, 3000);
    };

    const stopPolling = () => {
        if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
        }
    };

    const refreshAll = async (reloadConf = false) => {
        const installed = await checkInstalled();
        const installBox = document.getElementById('KANO_WG_INSTALL_BOX');
        const mainBox = document.getElementById('KANO_WG_MAIN_BOX');
        if (!installBox || !mainBox) return;

        if (!installed) {
            installBox.style.display = 'block';
            mainBox.style.display = 'none';
            stopPolling();
            return;
        }
        installBox.style.display = 'none';
        mainBox.style.display = 'block';
        await pollOnce();
        await loadProfiles();
        if (reloadConf) await loadConfigText();
    };

    const openKeygenModal = async () => {
        if (!(await checkRoot())) return toast('请先开启高级功能', 'red');
        const res = await runShellWithRoot(`${SVC} genkeypair`, 10000);
        let kp;
        try {
            kp = JSON.parse(res.content.slice(res.content.indexOf('{')));
        } catch {
            return toast('生成密钥失败，请确认已完成安装', 'red');
        }
        const openwrtSnippet = `# 在 OpenWrt LuCI -> 网络 -> 接口 -> WireGuard -> Peers 添加此设备：
公钥 (Public Key): ${kp.public_key}
预共享密钥 (Preshared Key, 可选): ${kp.preshared_key}
允许的 IP (Allowed IPs):
  - 默认热点 SNAT 模式填: 10.66.0.2/32
  - 如需 OpenWrt 反向访问 U30 Air 热点设备 (关 SNAT): 10.66.0.2/32, 192.168.0.0/24`;

        const html = `
            <div style="font-size:12px;line-height:1.6;">
                <div style="margin-bottom:6px;"><strong>本机私钥 (PrivateKey)</strong>：</div>
                <input id="KANO_WG_KG_PRIV" readonly value="${escapeHtml(kp.private_key)}" style="width:100%;padding:5px;margin-bottom:8px;font-family:monospace;font-size:12px;box-sizing:border-box;">
                <div style="margin-bottom:6px;"><strong>本机公钥 (PublicKey，填到 OpenWrt Peer)</strong>：</div>
                <input id="KANO_WG_KG_PUB" readonly value="${escapeHtml(kp.public_key)}" style="width:100%;padding:5px;margin-bottom:8px;font-family:monospace;font-size:12px;box-sizing:border-box;">
                <div style="margin-bottom:6px;"><strong>预共享密钥 (PresharedKey，可选)</strong>：</div>
                <input id="KANO_WG_KG_PSK" readonly value="${escapeHtml(kp.preshared_key)}" style="width:100%;padding:5px;margin-bottom:8px;font-family:monospace;font-size:12px;box-sizing:border-box;">
                <div style="margin-bottom:4px;"><strong>OpenWrt 对端配置参考</strong>：</div>
                <textarea readonly style="width:100%;height:110px;padding:6px;font-family:monospace;font-size:11px;box-sizing:border-box;">${escapeHtml(openwrtSnippet)}</textarea>
            </div>
        `;
        if (typeof createModal === 'function') {
            createModal({
                name: 'kano_wg_keygen_modal',
                isMask: true,
                title: '🔑 WireGuard 密钥生成 & OpenWrt 对端参考',
                maxWidth: '560px',
                content: html,
                confirmBtnText: '填入当前配置 PrivateKey',
                closeBtnText: '关闭',
                onConfirm: () => {
                    const ta = document.getElementById('KANO_WG_CONF_EDITOR');
                    if (ta) {
                        if (/^PrivateKey\s*=.*/m.test(ta.value)) {
                            ta.value = ta.value.replace(/^PrivateKey\s*=.*/m, `PrivateKey = ${kp.private_key}`);
                        } else {
                            ta.value = `[Interface]\nPrivateKey = ${kp.private_key}\n` + ta.value;
                        }
                        toast('已替换左侧配置中的 PrivateKey（记得点击保存并重启）', 'green', 4500);
                    }
                    const m = document.getElementById('kano_wg_keygen_modal');
                    if (m) m.remove();
                },
                onClose: () => {
                    const m = document.getElementById('kano_wg_keygen_modal');
                    if (m) m.remove();
                },
            });
            const m = document.getElementById('kano_wg_keygen_modal');
            if (m) m.style.display = 'flex';
        } else {
            prompt('已生成私钥/公钥 (复制保存):', `PrivateKey=${kp.private_key}\nPublicKey=${kp.public_key}`);
        }
    };

    const openDiagModal = async () => {
        if (!(await checkRoot())) return toast('请先开启高级功能', 'red');
        toast('正在采集网络与内核诊断信息...', 'blue', 2500);
        const diagRes = await runShellWithRoot(`${SVC} diag`, 15000);
        const content = `
            <div style="display:flex;gap:6px;margin-bottom:8px;">
                <input id="KANO_WG_PING_TARGET" placeholder="输入 OpenWrt 隧道IP或内网IP，如 10.66.0.1 或 192.168.1.1" style="flex:1;padding:6px;font-size:12px;">
                <button id="KANO_WG_PING_RUN" type="button" style="margin:0;padding:4px 12px;">Ping 测试</button>
            </div>
            <pre id="KANO_WG_DIAG_OUT" style="max-height:360px;overflow:auto;padding:8px;background:rgba(0,0,0,0.35);border-radius:6px;font-size:11px;white-space:pre-wrap;word-break:break-all;margin:0;">${escapeHtml(diagRes?.content || '无输出')}</pre>
        `;
        if (typeof createModal === 'function') {
            const old = document.getElementById('kano_wg_diag_modal');
            if (old) old.remove();
            createModal({
                name: 'kano_wg_diag_modal',
                isMask: true,
                title: '🩺 WireGuard 网络与路由诊断',
                maxWidth: '680px',
                content,
                showConfirm: false,
                closeBtnText: '关闭',
                onClose: () => {
                    const m = document.getElementById('kano_wg_diag_modal');
                    if (m) m.remove();
                },
            });
            const m = document.getElementById('kano_wg_diag_modal');
            if (m) m.style.display = 'flex';
            const pingBtn = document.getElementById('KANO_WG_PING_RUN');
            if (pingBtn) {
                pingBtn.onclick = async () => {
                    const target = (document.getElementById('KANO_WG_PING_TARGET')?.value || '').trim().replace(/[^A-Za-z0-9.:_-]/g, '');
                    if (!target) return toast('请输入测试目标 IP', 'orange');
                    const outEl = document.getElementById('KANO_WG_DIAG_OUT');
                    if (outEl) outEl.textContent = `正在 ping ${target} ...`;
                    const pr = await runShellWithRoot(`${SVC} ping '${target}'`, 20000);
                    if (outEl) outEl.textContent = pr?.content || '无输出';
                };
            }
        } else {
            alert(diagRes?.content || '');
        }
    };

    const TEMPLATES = {
        openwrt_subnet: `# OpenWrt WireGuard 客户端 - 仅内网分流模式
[Interface]
PrivateKey = REPLACE_WITH_CLIENT_PRIVATE_KEY
Address = 10.66.0.2/24
MTU = 1420

[Peer]
PublicKey = REPLACE_WITH_OPENWRT_SERVER_PUBLIC_KEY
# PresharedKey =
Endpoint = your-openwrt-ddns.example.com:51820
# 仅路由 WireGuard 隧道段与 OpenWrt LAN 网段
AllowedIPs = 10.66.0.0/24, 192.168.1.0/24
PersistentKeepalive = 25
`,
        openwrt_global: `# OpenWrt WireGuard 客户端 - 全局出口模式 (也可随时在面板切回子网分流)
[Interface]
PrivateKey = REPLACE_WITH_CLIENT_PRIVATE_KEY
Address = 10.66.0.2/24
MTU = 1420

[Peer]
PublicKey = REPLACE_WITH_OPENWRT_SERVER_PUBLIC_KEY
# PresharedKey =
Endpoint = your-openwrt-ddns.example.com:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`,
    };

    const mount = async () => {
        let container = null;
        for (let i = 0; i < 60; i++) {
            container = document.querySelector('.functions-container');
            if (container) break;
            await new Promise(r => setTimeout(r, 200));
        }
        if (!container) return;

        container.insertAdjacentHTML('afterend', `
            <div id="${PLUGIN_ID}" style="width:100%;margin-top:10px;">
                <style>
                    #${PLUGIN_ID} .kwg-status-bar { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }
                    #${PLUGIN_ID} .kwg-badge { font-size:12px; padding:3px 8px; border-radius:6px; background:rgba(255,255,255,0.08); }
                    #${PLUGIN_ID} .kwg-ok { background:rgba(34,197,94,0.22); color:#4ade80; }
                    #${PLUGIN_ID} .kwg-off { background:rgba(239,68,68,0.22); color:#f87171; }
                    #${PLUGIN_ID} .kwg-warn { background:rgba(245,158,11,0.25); color:#fbbf24; }
                    #${PLUGIN_ID} .kwg-actions { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:10px; align-items:center; }
                    #${PLUGIN_ID} .kwg-grid { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
                    @media (max-width: 820px) { #${PLUGIN_ID} .kwg-grid { grid-template-columns:1fr; } }
                    #${PLUGIN_ID} .kwg-card { padding:10px; border-radius:10px; background:rgba(255,255,255,0.04); }
                    #${PLUGIN_ID} .kwg-subbar { display:flex; flex-wrap:wrap; gap:6px; align-items:center; justify-content:space-between; margin-bottom:8px; font-size:12px; }
                    #${PLUGIN_ID} .kwg-opt-row { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:8px; padding:8px; border-radius:8px; background:rgba(255,255,255,0.05); font-size:12px; }
                    #${PLUGIN_ID} textarea.kwg-mono { width:100%; height:310px; font-family:monospace; font-size:12px !important; line-height:1.45; border:1px solid rgba(255,255,255,0.12); border-radius:8px; padding:8px; box-sizing:border-box; white-space:pre; background:rgba(0,0,0,0.22); color:inherit; resize:vertical; }
                    #${PLUGIN_ID} .kwg-peer-card { padding:8px 10px; margin-bottom:8px; border-radius:8px; background:rgba(0,0,0,0.22); border:1px solid rgba(255,255,255,0.08); font-size:12px; }
                    #${PLUGIN_ID} .kwg-peer-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; gap:6px; flex-wrap:wrap; }
                    #${PLUGIN_ID} .kwg-peer-row { display:flex; gap:6px; margin:3px 0; flex-wrap:wrap; opacity:0.9; }
                    #${PLUGIN_ID} .kwg-empty { padding:24px 12px; text-align:center; opacity:0.7; font-size:13px; }
                    #${PLUGIN_ID} .kwg-small-btn { margin:0 !important; padding:3px 8px !important; font-size:12px !important; }
                </style>
                <div class="title" style="margin:6px 0;">
                    <strong>WireGuard 组网 (OpenWrt 客户端)</strong>
                    <div style="display:inline-block;" id="collapse_kano_wg_btn"></div>
                </div>
                <div class="collapse" id="collapse_kano_wg" data-name="close" style="height:0px;overflow:hidden;">
                    <div class="collapse_box">
                        <!-- 未安装视图 -->
                        <div id="KANO_WG_INSTALL_BOX" style="display:none;padding:12px;">
                            <div style="margin-bottom:10px;font-size:13px;opacity:0.9;">
                                WireGuard 后端运行时尚未部署到 <code>/data/kano_wireguard</code>。支持 <strong>GitHub 在线安装</strong> 或 <strong>直接上传本地离线包 <code>kano_wireguard.zip</code></strong>：
                            </div>
                            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center;">
                                <input id="KANO_WG_ZIP_URL" value="${DEFAULT_ZIP_URL}" style="flex:1;min-width:260px;padding:6px 8px;border-radius:6px;border:1px solid rgba(255,255,255,0.2);background:rgba(0,0,0,0.25);color:inherit;font-size:12px;">
                                <button id="KANO_WG_BTN_MIRROR" type="button" class="kwg-small-btn">切换 GitHub 镜像加速</button>
                                <button id="KANO_WG_BTN_ONLINE_INSTALL" type="button" style="margin:0;background:#16a34a;color:#fff;">🚀 在线一键安装</button>
                            </div>
                            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                                <input id="KANO_WG_ZIP_FILE" type="file" accept=".zip" style="display:none;">
                                <button id="KANO_WG_BTN_OFFLINE_INSTALL" type="button" style="margin:0;background:#2563eb;color:#fff;">📦 上传离线包 kano_wireguard.zip 部署</button>
                                <span style="font-size:12px;opacity:0.75;">(无需公网或网盘，经 UFI-TOOLS 本地直传设备解压)</span>
                            </div>
                        </div>

                        <!-- 已安装主控视图 -->
                        <div id="KANO_WG_MAIN_BOX" style="display:none;">
                            <div id="KANO_WG_STATUS_BAR" class="kwg-status-bar"></div>

                            <div class="kwg-actions">
                                <button id="KANO_WG_BTN_START" type="button" style="margin:0;">启动 / 重启</button>
                                <button id="KANO_WG_BTN_STOP" type="button" style="margin:0;">停止</button>
                                <button id="KANO_WG_BTN_NAT" type="button" style="margin:0;" title="允许连接本机热点的设备共享 WireGuard 隧道">热点转发</button>
                                <button id="KANO_WG_BTN_BOOT" type="button" style="margin:0;">开机自启</button>
                                <button id="KANO_WG_BTN_SFP" type="button" style="margin:0;" title="切换展锐硬件转发 /proc/net/sfp/enable">SFP硬件转发</button>
                                <button id="KANO_WG_BTN_KEYGEN" type="button" style="margin:0;">生成密钥</button>
                                <button id="KANO_WG_BTN_DIAG" type="button" style="margin:0;">网络诊断 / Ping</button>
                                <button id="KANO_WG_BTN_UNINSTALL" type="button" style="margin:0;background:#b91c1c;color:#fff;">卸载</button>
                            </div>

                            <div class="kwg-opt-row">
                                <label>路由模式:
                                    <select id="KANO_WG_ROUTE_MODE" style="padding:2px 6px;border-radius:4px;">
                                        <option value="auto">跟随配置 (AllowedIPs)</option>
                                        <option value="subnet">仅内网分流</option>
                                        <option value="global">全局 IPv4 出口</option>
                                    </select>
                                </label>
                                <label title="仅在「仅内网分流」模式生效，留空自动使用 AllowedIPs 中的内网段">分流子网:
                                    <input id="KANO_WG_OPT_SUBNETS" placeholder="如 10.66.0.0/24,192.168.1.0/24" style="width:190px;padding:2px 6px;border-radius:4px;font-size:12px;">
                                </label>
                                <label><input id="KANO_WG_OPT_SNAT" type="checkbox" checked> 热点 SNAT</label>
                                <label><input id="KANO_WG_OPT_DDNS" type="checkbox" checked> DDNS 保活</label>
                                <label>Endpoint 偏好:
                                    <select id="KANO_WG_OPT_PREFER" style="padding:2px 6px;border-radius:4px;">
                                        <option value="auto">自动 (IPv4/纯IPv6)</option>
                                        <option value="v6">优先 IPv6</option>
                                        <option value="v4">优先 IPv4</option>
                                    </select>
                                </label>
                                <button id="KANO_WG_BTN_APPLY_OPTS" type="button" class="kwg-small-btn">应用策略并重启</button>
                            </div>

                            <div class="kwg-grid">
                                <!-- 左栏：配置编辑 -->
                                <div class="kwg-card">
                                    <div class="kwg-subbar">
                                        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                                            <strong>配置文件</strong>
                                            <select id="KANO_WG_PROFILE_SEL" style="padding:2px 6px;border-radius:4px;font-size:12px;"></select>
                                            <button id="KANO_WG_BTN_NEW_PROF" type="button" class="kwg-small-btn">+新建</button>
                                            <button id="KANO_WG_BTN_DEL_PROF" type="button" class="kwg-small-btn">删除</button>
                                        </div>
                                        <div style="display:flex;gap:5px;flex-wrap:wrap;">
                                            <select id="KANO_WG_TPL_SEL" style="padding:2px 4px;border-radius:4px;font-size:11px;">
                                                <option value="">套用模板...</option>
                                                <option value="openwrt_subnet">OpenWrt 内网分流</option>
                                                <option value="openwrt_global">OpenWrt 全局出口</option>
                                            </select>
                                            <input id="KANO_WG_IMPORT_CONF" type="file" accept=".conf,.txt" style="display:none;">
                                            <button id="KANO_WG_BTN_IMPORT" type="button" class="kwg-small-btn">导入.conf</button>
                                            <button id="KANO_WG_BTN_READ" type="button" class="kwg-small-btn">读取</button>
                                            <button id="KANO_WG_BTN_SAVE" type="button" class="kwg-small-btn" style="background:var(--dark-btn-color-active);">保存并重启</button>
                                        </div>
                                    </div>
                                    <textarea id="KANO_WG_CONF_EDITOR" class="kwg-mono" spellcheck="false" placeholder="粘贴 OpenWrt 导出的 WireGuard 客户端配置..."></textarea>
                                </div>

                                <!-- 右栏：Peer 实时状态 / 日志 -->
                                <div class="kwg-card">
                                    <div class="kwg-subbar">
                                        <div style="display:flex;gap:6px;align-items:center;">
                                            <button id="KANO_WG_TAB_PEERS" type="button" class="kwg-small-btn" style="background:var(--dark-btn-color-active);">Peer 实时状态</button>
                                            <button id="KANO_WG_TAB_LOG" type="button" class="kwg-small-btn">运行日志</button>
                                        </div>
                                        <div style="display:flex;gap:5px;">
                                            <button id="KANO_WG_BTN_REFRESH" type="button" class="kwg-small-btn">刷新</button>
                                            <button id="KANO_WG_BTN_EXPORT_LOG" type="button" class="kwg-small-btn">导出日志</button>
                                        </div>
                                    </div>
                                    <div id="KANO_WG_PEERS_VIEW" style="max-height:310px;overflow:auto;"></div>
                                    <textarea id="KANO_WG_LOG_VIEW" class="kwg-mono" readonly style="display:none;"></textarea>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        `);

        // Bind install handlers
        document.getElementById('KANO_WG_BTN_MIRROR').onclick = () => {
            const inp = document.getElementById('KANO_WG_ZIP_URL');
            if (!inp) return;
            if (inp.value.startsWith(GH_PROXY_PREFIX)) {
                inp.value = inp.value.slice(GH_PROXY_PREFIX.length);
                toast('已切换为 GitHub 直连地址', 'blue', 2500);
            } else {
                inp.value = GH_PROXY_PREFIX + inp.value;
                toast('已启用 GitHub 镜像加速前缀', 'green', 2500);
            }
        };
        document.getElementById('KANO_WG_BTN_ONLINE_INSTALL').onclick = () => {
            const url = document.getElementById('KANO_WG_ZIP_URL')?.value || DEFAULT_ZIP_URL;
            deployOnlineZip(url);
        };
        const zipInput = document.getElementById('KANO_WG_ZIP_FILE');
        document.getElementById('KANO_WG_BTN_OFFLINE_INSTALL').onclick = () => zipInput.click();
        zipInput.onchange = async (e) => {
            const file = e.target.files && e.target.files[0];
            e.target.value = '';
            if (file) await deployUploadedZip(file);
        };

        // Bind main action handlers
        document.getElementById('KANO_WG_BTN_START').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            toast('正在启动/重启 WireGuard ...', 'blue', 3000);
            const r = await runShellWithRoot(`${SVC} restart`, 30000);
            toast((r?.content || (r?.success ? '已启动' : '启动失败')).replaceAll('\n', '<br>'), r?.success ? 'green' : 'red', 5000);
            await pollOnce();
        };

        document.getElementById('KANO_WG_BTN_STOP').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            const r = await runShellWithRoot(`${SVC} stop`, 20000);
            toast((r?.content || '已停止').replaceAll('\n', '<br>'), 'green', 4000);
            await pollOnce();
        };

        document.getElementById('KANO_WG_BTN_NAT').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            const enable = !(currentState && currentState.hotspot_enabled);
            const r = await runShellWithRoot(`${SVC} ${enable ? 'enable_ap_access' : 'disable_ap_access'}`, 15000);
            toast(r?.content || (enable ? '已开启热点转发' : '已关闭热点转发'), 'green', 4000);
            await pollOnce();
        };

        document.getElementById('KANO_WG_BTN_BOOT').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            const isBoot = !!(currentState && currentState.boot_enabled);
            if (isBoot) {
                await runShellWithRoot(`sed -i '/kano_wireguard/d' ${BOOT_SH}`, 10000);
                toast('已取消开机自启', 'green', 3000);
            } else {
                await runShellWithRoot(`grep -qxF '${SVC} start' ${BOOT_SH} 2>/dev/null || echo '${SVC} start' >> ${BOOT_SH}`, 10000);
                toast('已设置开机自启', 'green', 3000);
            }
            await pollOnce();
        };

        document.getElementById('KANO_WG_BTN_SFP').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            const target = (currentState && currentState.sfp_enable === '0') ? '1' : '0';
            const r = await runShellWithRoot(`${SVC} toggle_sfp ${target}`, 10000);
            toast(r?.content || `SFP 已切换为 ${target}`, 'green', 3500);
            await pollOnce();
        };

        document.getElementById('KANO_WG_BTN_KEYGEN').onclick = openKeygenModal;
        document.getElementById('KANO_WG_BTN_DIAG').onclick = openDiagModal;

        document.getElementById('KANO_WG_BTN_UNINSTALL').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            if (uninstallResetTimer) clearTimeout(uninstallResetTimer);
            uninstallResetTimer = setTimeout(() => { uninstallClicks = 0; }, 2500);
            uninstallClicks++;
            if (uninstallClicks < 3) {
                return toast(`再点击 ${3 - uninstallClicks} 次确认卸载 WireGuard`, 'orange', 2500);
            }
            uninstallClicks = 0;
            toast('正在停止并卸载 WireGuard ...', 'blue', 3000);
            await runShellWithRoot(`${SVC} stop 2>/dev/null; sed -i '/kano_wireguard/d' ${BOOT_SH} 2>/dev/null; rm -rf ${MODULE_DIR}`, 20000);
            toast('WireGuard 已彻底卸载', 'green', 4000);
            await refreshAll(false);
        };

        // Strategy options apply
        document.getElementById('KANO_WG_BTN_APPLY_OPTS').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            try {
                toast('正在保存路由策略并重启 WireGuard ...', 'blue', 3000);
                await saveSettingsPatch({
                    ROUTE_MODE: document.getElementById('KANO_WG_ROUTE_MODE').value,
                    SUBNET_CIDRS: (document.getElementById('KANO_WG_OPT_SUBNETS').value || '').trim(),
                    SNAT_ENABLED: document.getElementById('KANO_WG_OPT_SNAT').checked ? 'true' : 'false',
                    DDNS_WATCH: document.getElementById('KANO_WG_OPT_DDNS').checked ? 'true' : 'false',
                    ENDPOINT_PREFER: document.getElementById('KANO_WG_OPT_PREFER').value,
                });
                const r = await runShellWithRoot(`${SVC} restart`, 30000);
                toast((r?.content || '策略已生效').replaceAll('\n', '<br>'), r?.success ? 'green' : 'red', 5000);
                await pollOnce();
            } catch (e) {
                toast(`保存策略失败: ${e.message}`, 'red', 5000);
            }
        };

        // Profile management
        document.getElementById('KANO_WG_PROFILE_SEL').onchange = async (e) => {
            const name = e.target.value;
            await runShellWithRoot(`${SVC} switch_profile '${name}'`, 10000);
            toast(`已切换到 ${name}.conf（点击「启动/重启」生效）`, 'green', 3500);
            await loadConfigText();
            await pollOnce();
        };
        document.getElementById('KANO_WG_BTN_NEW_PROF').onclick = async () => {
            const raw = prompt('输入新配置档案名（仅字母/数字/下划线/短横线，例如 home_openwrt）:');
            const clean = (raw || '').replace(/[^A-Za-z0-9_-]/g, '');
            if (!clean) return;
            await runShellWithRoot(`${SVC} switch_profile '${clean}'`, 10000);
            await loadProfiles();
            await loadConfigText();
            toast(`已创建并切换至 ${clean}.conf`, 'green', 3500);
        };
        document.getElementById('KANO_WG_BTN_DEL_PROF').onclick = async () => {
            const sel = document.getElementById('KANO_WG_PROFILE_SEL');
            const name = sel?.value;
            if (!name || name === 'wg0') return toast('默认配置 wg0.conf 不可删除', 'orange');
            if (!confirm(`确定删除配置档案 ${name}.conf ？`)) return;
            const r = await runShellWithRoot(`${SVC} delete_profile '${name}'`, 10000);
            toast(r?.content || '已删除', 'green', 3000);
            await loadProfiles();
            await loadConfigText();
        };

        // Template & .conf import/save/read
        document.getElementById('KANO_WG_TPL_SEL').onchange = (e) => {
            const key = e.target.value;
            e.target.value = '';
            if (!key || !TEMPLATES[key]) return;
            const ta = document.getElementById('KANO_WG_CONF_EDITOR');
            if (ta) {
                ta.value = TEMPLATES[key];
                toast('已载入模板，请替换密钥与 OpenWrt 地址后保存', 'blue', 4000);
            }
        };
        const importInput = document.getElementById('KANO_WG_IMPORT_CONF');
        document.getElementById('KANO_WG_BTN_IMPORT').onclick = () => importInput.click();
        importInput.onchange = async (e) => {
            const f = e.target.files && e.target.files[0];
            e.target.value = '';
            if (!f) return;
            const txt = await f.text();
            const ta = document.getElementById('KANO_WG_CONF_EDITOR');
            if (ta) {
                ta.value = txt;
                toast(`已导入 ${f.name}，请核对后点击「保存并重启」`, 'green', 4000);
            }
        };
        document.getElementById('KANO_WG_BTN_READ').onclick = async () => {
            await loadConfigText();
            toast('已重新读取配置文件', 'green', 2500);
        };
        document.getElementById('KANO_WG_BTN_SAVE').onclick = async () => {
            if (!(await checkRoot())) return toast('请先开启高级功能！', 'red');
            const ta = document.getElementById('KANO_WG_CONF_EDITOR');
            if (!ta || !ta.value.trim()) return toast('配置内容不能为空', 'orange');
            try {
                toast('正在上传并校验配置...', 'blue', 3000);
                await uploadTextFileToDevice(ta.value, 'wg0.conf', currentConfPath, '600');
                const valRes = await runShellWithRoot(`${SVC} validate`, 10000);
                if (!valRes || !valRes.success) {
                    return toast(`配置已保存但校验未通过：<br><pre style="white-space:pre-wrap;margin:4px 0 0;">${escapeHtml(valRes?.content || '')}</pre>`, 'red', 8000);
                }
                toast('校验通过，正在重启 WireGuard ...', 'blue', 3000);
                const r = await runShellWithRoot(`${SVC} restart`, 30000);
                toast((r?.content || '保存并重启成功').replaceAll('\n', '<br>'), r?.success ? 'green' : 'red', 5000);
                await pollOnce();
            } catch (e) {
                toast(`保存失败: ${e.message}`, 'red', 6000);
            }
        };

        // Right-column tabs
        const tabPeers = document.getElementById('KANO_WG_TAB_PEERS');
        const tabLog = document.getElementById('KANO_WG_TAB_LOG');
        const peersView = document.getElementById('KANO_WG_PEERS_VIEW');
        const logView = document.getElementById('KANO_WG_LOG_VIEW');

        tabPeers.onclick = () => {
            activeTab = 'peers';
            tabPeers.style.background = 'var(--dark-btn-color-active)';
            tabLog.style.background = '';
            peersView.style.display = 'block';
            logView.style.display = 'none';
            pollOnce();
        };
        tabLog.onclick = () => {
            activeTab = 'log';
            tabLog.style.background = 'var(--dark-btn-color-active)';
            tabPeers.style.background = '';
            peersView.style.display = 'none';
            logView.style.display = 'block';
            refreshLog();
        };
        document.getElementById('KANO_WG_BTN_REFRESH').onclick = () => {
            activeTab === 'peers' ? pollOnce() : refreshLog();
            toast('已刷新', 'green', 1500);
        };
        document.getElementById('KANO_WG_BTN_EXPORT_LOG').onclick = async () => {
            const res = await runShellWithRoot(`cat ${MODULE_DIR}/wireguard.log 2>/dev/null || echo ""`, 10000);
            const safe = (res?.content || '').replace(/(PrivateKey|PresharedKey)\s*=\s*\S+/gi, '$1 = ***REDACTED***');
            const blob = new Blob([safe], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'wireguard_u30air.log';
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
            toast('日志已导出（私钥已自动脱敏）', 'green', 3000);
        };

        // Collapse wiring (polls only while expanded)
        if (typeof collapseGen === 'function') {
            collapseGen('#collapse_kano_wg_btn', '#collapse_kano_wg', '#collapse_kano_wg', async (state) => {
                if (state === 'open') {
                    await refreshAll(true);
                    if (await checkInstalled()) startPolling();
                } else {
                    stopPolling();
                }
            });
        }
        if (localStorage.getItem('#collapse_kano_wg') === 'open') {
            await refreshAll(true);
            if (await checkInstalled()) startPolling();
        }

        window.addEventListener('beforeunload', stopPolling);
    };

    window.__KANO_WG__ = { refreshAll, pollOnce };
    mount();
})();
//</script>
