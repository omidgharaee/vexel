(() => {
  const tokenMeta = document.querySelector('meta[name="session-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute('content') : '';

  const state = {
    snapshot: null,
    runningApps: [],
    selectedRunningApp: '',
    runningAppSearch: '',
    activeProxies: [],
    systemConns: [],
    sysConnSearch: '',
    discoveredModalAppId: '',
    discoveredSearch: '',
    appLinkTests: {},
    bridgeTests: {},
    bridgeRenderSig: '',
    bridgeDropdownOpen: false,
    filter: 'all',
    search: '',
    settingsDirty: false,
    updateInfo: null,
    updatePollTimer: null,
  };

  const $ = (id) => document.getElementById(id);
  const t = (key, vars) => (window.VexelI18n ? window.VexelI18n.t(key, vars) : key);

  const THEME_ICONS = {
    sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>',
    moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',
  };

  function getCurrentTheme() {
    return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
  }

  function applyTheme(theme) {
    const next = theme === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('vexel_theme', next);
    } catch {}
    const btn = $('btn-theme-toggle');
    if (btn) {
      const tip = next === 'light' ? t('header.theme_to_dark') : t('header.theme_to_light');
      btn.innerHTML = next === 'light' ? THEME_ICONS.moon : THEME_ICONS.sun;
      btn.dataset.tooltip = tip;
      btn.title = tip;
      btn.setAttribute('aria-label', tip);
    }
    const sel = $('select-theme');
    if (sel && sel.value !== next) {
      sel.value = next;
    }
    if (typeof drawTrafficSparkline === 'function') {
      drawTrafficSparkline();
    }
  }

  async function api(method, url, body) {
    const opts = {
      method,
      headers: { 'X-Session-Token': SESSION_TOKEN },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(url, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `${t('common.error')} (${resp.status})`);
    }
    return data;
  }

  async function apiStream(method, url, body, onItem) {
    const opts = {
      method,
      headers: { 'X-Session-Token': SESSION_TOKEN },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(url, opts);
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      throw new Error(data.error || `${t('common.error')} (${resp.status})`);
    }
    const handleLine = (rawLine) => {
      const line = rawLine.trim();
      if (!line) return;
      const item = JSON.parse(line);
      if (item && item.error && !item.configId) {
        throw new Error(item.error);
      }
      if (onItem) onItem(item);
    };
    if (!resp.body || typeof resp.body.getReader !== 'function') {
      const text = await resp.text();
      for (const line of text.split(/\r?\n/)) {
        handleLine(line);
      }
      return;
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (value) {
        buf += decoder.decode(value, { stream: !done });
        let nl;
        while ((nl = buf.indexOf('\n')) !== -1) {
          handleLine(buf.slice(0, nl));
          buf = buf.slice(nl + 1);
        }
      }
      if (done) break;
    }
    const tail = buf + decoder.decode();
    if (tail.trim()) {
      handleLine(tail);
    }
  }

  function toast(message, type = 'ok') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    $('toast-container').appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    let v = bytes;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
  }

  function formatTime(iso) {
    if (!iso) return '';
    return new Date(iso).toLocaleTimeString('en-GB', { hour12: false });
  }

  function actionLabel(action) {
    if (action === 'direct') return t('rules.act_direct');
    if (action === 'tunnel') return t('rules.act_tunnel');
    if (action === 'config') return t('apps.route_config');
    if (action === 'proxy') return t('apps.route_proxy');
    return t('rules.act_block');
  }

  function nextActionInCycle(action) {
    if (action === 'direct') return 'tunnel';
    if (action === 'tunnel') return 'block';
    return 'direct';
  }

  function buildProxyURL(scheme, rawAddr) {
    const addr = (rawAddr || '').trim();
    if (!addr) return '';
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(addr)) return addr;
    return `${scheme || 'socks5'}://${addr}`;
  }

  function splitProxyURL(fullURL) {
    const raw = (fullURL || '').trim();
    if (!raw) return { scheme: 'socks5', addr: '' };
    const m = raw.match(/^(socks5h?|https?):\/\/(.+)$/i);
    if (m) {
      const sch = m[1].toLowerCase() === 'socks5h' ? 'socks5' : m[1].toLowerCase();
      return { scheme: sch, addr: m[2] };
    }
    return { scheme: 'socks5', addr: raw };
  }

  function nextAppActionInCycle(action) {
    if (action === 'direct') return 'tunnel';
    if (action === 'tunnel') return 'config';
    if (action === 'config') return 'proxy';
    if (action === 'proxy') return 'block';
    return 'direct';
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(t('toast.copied', { label: label || '', text }));
    } catch {
      toast(text);
    }
  }

  async function refreshStatus() {
    try {
      const showRoutes = !$('modal-session-routes').classList.contains('hidden');
      const snap = await api('GET', showRoutes ? '/api/status' : '/api/status?routes=0');
      state.snapshot = snap;
      renderAll();
    } catch (err) {
      console.error(err);
    }
  }

  function renderAll() {
    const s = state.snapshot;
    if (!s) return;

    if (window.VexelI18n && s.language) {
      window.VexelI18n.setLang(s.language);
    }
    if (s.theme) {
      applyTheme(s.theme);
    } else {
      applyTheme(getCurrentTheme());
    }

    // Header
    $('listen-addr-label').textContent = s.listenAddr || '127.0.0.1:10908';
    $('status-dot').className = s.running ? 'dot on' : 'dot';

    const toggleBtn = $('btn-toggle-gateway');
    if (s.running) {
      toggleBtn.textContent = t('settings.stop_proxy');
      toggleBtn.className = 'btn btn-danger btn-sm';
    } else {
      toggleBtn.textContent = t('settings.start_proxy');
      toggleBtn.className = 'btn btn-primary btn-sm';
    }

    const tunnelBadge = $('badge-tunnel');
    const extGroup = $('ext-tunnel-group');
    const extBadge = $('badge-ext-tunnel');
    const extBtn = $('btn-disconnect-external');
    const ext = s.externalTunnel?.active ? s.externalTunnel : null;

    if (s.coreStatus?.active) {
      tunnelBadge.className = 'pill pill-ok';
      const cName = s.coreStatus.activeConfigName || 'Auto';
      const modeTag = s.coreStatus.mode === 'tunnel' ? 'TUN' : (s.coreStatus.mode === 'hybrid' ? 'TUN+Proxy' : 'Proxy');
      tunnelBadge.textContent = `Xray (${modeTag}): ${cName}`;
    } else if (s.upstreamTunnelUrl) {
      tunnelBadge.className = 'pill pill-tunnel';
      tunnelBadge.textContent = `Upstream: ${s.upstreamTunnelUrl}`;
    } else if (ext) {
      tunnelBadge.className = 'pill pill-muted hidden';
    } else if (s.tunnelConnected && s.tunnelAdapter) {
      tunnelBadge.className = 'pill pill-ok';
      tunnelBadge.textContent = `TUN: ${s.tunnelAdapter.name}`;
    } else {
      tunnelBadge.className = 'pill pill-warn';
      tunnelBadge.textContent = t('core.status_disconnected');
    }

    if (extGroup && extBadge && extBtn) {
      if (ext) {
        const extName = ext.appName || ext.adapterName || ext.proxyAddress || 'VPN';
        const kindLabel = ext.kind === 'proxy'
          ? t('header.ext_kind_proxy')
          : (ext.kind === 'both' ? t('header.ext_kind_both') : t('header.ext_kind_tun'));
        const label = t('header.ext_tunnel', { name: extName, kind: kindLabel });
        const tip = t('header.ext_disconnect_tip', { name: extName });
        const detailParts = [];
        if (ext.adapterName) detailParts.push(`TUN: ${ext.adapterName}`);
        if (ext.proxyAddress) detailParts.push(`Proxy: ${ext.proxyAddress}`);
        if (ext.processNames?.length) detailParts.push(ext.processNames.join(', '));

        extBadge.innerHTML = `<span class="ext-dot" aria-hidden="true"></span><span>${escapeHtml(label)}</span>`;
        extBadge.title = detailParts.join(' • ');
        extBtn.dataset.extName = extName;
        extBtn.dataset.tooltip = tip;
        extBtn.title = tip;
        extBtn.setAttribute('aria-label', tip);
        extGroup.classList.remove('hidden');
      } else {
        extGroup.classList.add('hidden');
      }
    }

    window.VexelConfigs?.render(s);

    // Local/LAN + Active Directory Bypass bar
    $('chk-bypass-local').checked = !!s.bypassLocalNetworks;
    const lanBadge = $('badge-bypass-local');
    if (s.bypassLocalNetworks) {
      lanBadge.className = 'pill pill-ok';
      lanBadge.textContent = t('lan.on');
    } else {
      lanBadge.className = 'pill pill-muted';
      lanBadge.textContent = t('lan.off');
    }

    const ad = s.activeDirectory || {};
    const adLine = $('ad-status-line');
    if (ad.joined) {
      const dcPart = ad.dcAddress ? ` • DC: ${ad.dcAddress}` : ad.dcName ? ` • DC: ${ad.dcName}` : '';
      const nrptPart = ad.nrptActive ? ' • NRPT DNS: ACTIVE' : '';
      adLine.textContent = t('ad.joined', { domain: ad.domainName || ad.netbiosName || 'Detected', dc: dcPart, nrpt: nrptPart });
    } else {
      adLine.textContent = t('ad.workgroup');
    }

    // Transparent Session Mode bar
    $('chk-transparent').checked = !!s.transparentEnabled;
    const tBadge = $('badge-transparent');
    const routeCount = s.sessionRouteCount ?? (s.sessionRoutes || []).length;
    const svc = s.serviceStatus || {};
    const canWinRoute = s.isAdmin || (svc.installed && svc.running);
    if (s.transparentEnabled && canWinRoute) {
      tBadge.className = 'pill pill-ok';
      tBadge.textContent = t('winroute.on', { count: routeCount });
    } else if (s.transparentEnabled && !canWinRoute) {
      tBadge.className = 'pill pill-warn';
      tBadge.textContent = t('winroute.need_admin');
    } else {
      tBadge.className = 'pill pill-muted';
      tBadge.textContent = t('winroute.off');
    }
    const showRoutesBtn = $('btn-show-session-routes');
    if (showRoutesBtn) {
      showRoutesBtn.classList.toggle('hidden', routeCount === 0);
    }
    if (s.sessionRoutes && !$('modal-session-routes').classList.contains('hidden')) {
      renderSessionRoutesModal();
    }

    const adminBadge = $('badge-admin-state');
    if (s.isAdmin) {
      adminBadge.className = 'pill pill-ok';
      adminBadge.textContent = t('header.admin');
    } else {
      adminBadge.className = 'pill pill-muted';
      adminBadge.textContent = t('header.non_admin');
    }
    $('btn-elevate').classList.toggle('hidden', !!s.isAdmin || !!svc.installed);

    // Background Windows Helper Service status (Header + Settings)
    const svcHeaderBadge = $('badge-service-state');
    const svcHeaderBtn = $('btn-header-svc-action');
    const svcDetailBadge = $('service-detail-badge');
    const svcIcons = {
      install: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M4 19h16"/></svg>',
      start: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M8 5.5v13l10-6.5-10-6.5Z"/></svg>',
      restart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>',
    };
    if (svc.installed && svc.running) {
      if (svcHeaderBadge) {
        svcHeaderBadge.className = 'pill pill-ok';
        svcHeaderBadge.textContent = t('header.svc_running');
      }
      if (svcHeaderBtn) {
        const tip = t('header.svc_act_restart');
        svcHeaderBtn.className = 'svc-icon-btn svc-act-restart' + (svcHeaderBtn.disabled ? ' is-busy' : '');
        svcHeaderBtn.dataset.svcAction = 'restart';
        svcHeaderBtn.dataset.tooltip = tip;
        svcHeaderBtn.title = tip;
        svcHeaderBtn.setAttribute('aria-label', tip);
        svcHeaderBtn.innerHTML = svcIcons.restart;
      }
      if (svcDetailBadge) {
        svcDetailBadge.className = 'pill pill-ok';
        svcDetailBadge.textContent = t('svc.status_running');
      }
    } else if (svc.installed) {
      if (svcHeaderBadge) {
        svcHeaderBadge.className = 'pill pill-warn';
        svcHeaderBadge.textContent = t('header.svc_stopped');
      }
      if (svcHeaderBtn) {
        const tip = t('header.svc_act_start');
        svcHeaderBtn.className = 'svc-icon-btn svc-act-start' + (svcHeaderBtn.disabled ? ' is-busy' : '');
        svcHeaderBtn.dataset.svcAction = 'start';
        svcHeaderBtn.dataset.tooltip = tip;
        svcHeaderBtn.title = tip;
        svcHeaderBtn.setAttribute('aria-label', tip);
        svcHeaderBtn.innerHTML = svcIcons.start;
      }
      if (svcDetailBadge) {
        svcDetailBadge.className = 'pill pill-warn';
        svcDetailBadge.textContent = t('svc.status_stopped');
      }
    } else {
      if (svcHeaderBadge) {
        svcHeaderBadge.className = 'pill pill-muted';
        svcHeaderBadge.textContent = t('header.svc_not_installed');
      }
      if (svcHeaderBtn) {
        const tip = t('header.svc_act_install');
        svcHeaderBtn.className = 'svc-icon-btn svc-act-install' + (svcHeaderBtn.disabled ? ' is-busy' : '');
        svcHeaderBtn.dataset.svcAction = 'install';
        svcHeaderBtn.dataset.tooltip = tip;
        svcHeaderBtn.title = tip;
        svcHeaderBtn.setAttribute('aria-label', tip);
        svcHeaderBtn.innerHTML = svcIcons.install;
      }
      if (svcDetailBadge) {
        svcDetailBadge.className = 'pill pill-muted';
        svcDetailBadge.textContent = t('svc.status_not_installed');
      }
    }
    $('btn-svc-install')?.classList.toggle('hidden', !!svc.installed);
    $('btn-svc-start')?.classList.toggle('hidden', !svc.installed || !!svc.running);
    $('btn-svc-stop')?.classList.toggle('hidden', !svc.installed || !svc.running);
    $('btn-svc-uninstall')?.classList.toggle('hidden', !svc.installed);

    const warnBox = $('transparent-warn');
    if (s.transparentWarning) {
      if (s.transparentWarning === 'winroute.warn_need_admin' || s.transparentWarning.includes('برای فعال‌سازی مسیریابی')) {
        warnBox.textContent = t('winroute.warn_need_admin');
      } else {
        warnBox.textContent = s.transparentWarning;
      }
      warnBox.classList.remove('hidden');
    } else {
      warnBox.classList.add('hidden');
    }

    // Stats & Live Speed Sparkline
    const st = s.stats || {};
    const core = s.coreStatus || {};
    $('stat-active').textContent = String(st.activeConnections || 0);
    $('stat-tunnel').textContent = String(st.tunnelConnections || 0);
    $('stat-direct').textContent = String(st.directConnections || 0);
    $('stat-blocked').textContent = String(st.blockedCount || 0);
    $('stat-bytes').textContent = formatBytes((st.totalBytesSent || 0) + (st.totalBytesRecv || 0));
    const downBps = core.speedDownBps || 0;
    const upBps = core.speedUpBps || 0;
    if ($('stat-speed-down')) $('stat-speed-down').textContent = `${formatBytes(downBps)}/s`;
    if ($('stat-speed-up')) $('stat-speed-up').textContent = `${formatBytes(upBps)}/s`;
    pushTrafficSample(downBps, upBps);

    renderAdaptersAndSettings(s);
    renderAppRules(s);
    renderDiscoveredModal();
    renderBridges(s);
    renderRules(s);
    renderLogs(s);
    $('config-path').textContent = s.configPath || '';
  }

  async function refreshSystemConns(showToast = false) {
    try {
      const list = await api('GET', '/api/system/connections');
      state.systemConns = list || [];
      renderSystemConns();
      if ((state.snapshot?.appRules || []).length > 0) {
        await refreshStatus();
      }
      if (showToast) toast(t('toast.sysconns_found', { count: state.systemConns.length }));
    } catch (err) {
      if (showToast) toast(err.message, 'err');
    }
  }

  async function refreshActiveProxies(showToast = false) {
    try {
      const list = await api('GET', '/api/proxies/active');
      state.activeProxies = list || [];

      const populate = (sel) => {
        if (!sel) return;
        const prev = sel.value;
        sel.innerHTML = '';
        const def = document.createElement('option');
        def.value = '';
        def.textContent = state.activeProxies.length
          ? t('apps.proxy_select', { count: state.activeProxies.length })
          : t('apps.proxy_none');
        sel.appendChild(def);

        for (const p of state.activeProxies) {
          const opt = document.createElement('option');
          opt.value = p.url;
          opt.dataset.scheme = p.scheme;
          opt.dataset.address = p.address;
          opt.textContent = p.label;
          sel.appendChild(opt);
        }
        if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
          sel.value = prev;
        }
      };

      populate($('select-active-proxy'));
      populate($('edit-select-active-proxy'));
      if (showToast) toast(t('toast.proxies_found', { count: state.activeProxies.length }));
    } catch (err) {
      if (showToast) toast(err.message, 'err');
    }
  }

  function renderSystemConns() {
    const list = state.systemConns || [];
    const q = state.sysConnSearch.trim().toLowerCase();
    const filtered = list.filter((c) => {
      if (!q) return true;
      const hay = `${c.exeName} ${c.remoteIp}:${c.remotePort} ${c.domain || ''}`.toLowerCase();
      return hay.includes(q);
    });

    $('sysconns-count').textContent = String(filtered.length);
    const tbody = $('sysconns-tbody');
    tbody.innerHTML = '';

    if (filtered.length === 0) {
      $('sysconns-empty').classList.remove('hidden');
      return;
    }
    $('sysconns-empty').classList.add('hidden');

    for (const c of filtered.slice(0, 150)) {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>
          <strong class="mono">${escapeHtml(c.exeName)}</strong>
          <div class="sub-meta">PID: ${c.pid}</div>
        </td>
        <td class="mono">${escapeHtml(c.remoteIp)}:${c.remotePort}</td>
        <td class="mono" style="color:var(--accent-blue)">${escapeHtml(c.domain || '—')}</td>
        <td><span class="kind-tag">${escapeHtml(c.state)}</span></td>
        <td>
          <div class="quick-btns">
            <button type="button" class="btn btn-ghost btn-xs sysconn-ip-rule" data-ip="${escapeHtml(c.remoteIp)}" data-action="direct">${escapeHtml(t('sysconn.ip_direct'))}</button>
            <button type="button" class="btn btn-ghost btn-xs sysconn-ip-rule" data-ip="${escapeHtml(c.remoteIp)}" data-action="tunnel">${escapeHtml(t('sysconn.ip_tunnel'))}</button>
            <button type="button" class="btn btn-ghost btn-xs sysconn-app-rule" data-exe="${escapeHtml(c.exeName)}" data-path="${escapeHtml(c.exePath || '')}">${escapeHtml(t('sysconn.add_app'))}</button>
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    }
  }

  function updateRunningAppTriggerText() {
    const triggerText = $('running-app-trigger-text');
    if (!triggerText) return;
    const selected = state.runningApps.find((a) => a.exeName === state.selectedRunningApp);
    if (selected) {
      const connTxt = selected.activeConns > 0 ? ` | ${t('apps.conn_count', { count: selected.activeConns })}` : '';
      triggerText.textContent = `${selected.exeName} (${t('apps.process_count', { count: selected.processCount })}${connTxt})`;
    } else {
      triggerText.textContent = t('apps.running_select', { count: state.runningApps.length });
    }
  }

  function renderRunningAppPicker() {
    updateRunningAppTriggerText();
    const listEl = $('running-app-list');
    if (!listEl) return;

    const q = state.runningAppSearch.trim().toLowerCase();
    const filtered = state.runningApps.filter(
      (a) =>
        !q ||
        (a.exeName || '').toLowerCase().includes(q) ||
        (a.exePath || '').toLowerCase().includes(q)
    );

    if (filtered.length === 0) {
      listEl.innerHTML = `<div class="app-picker-empty">${escapeHtml(t('apps.running_empty'))}</div>`;
      return;
    }

    listEl.innerHTML = filtered
      .map((a) => {
        const connTxt = a.activeConns > 0 ? ` • ${t('apps.conn_count', { count: a.activeConns })}` : '';
        const selectedCls = a.exeName === state.selectedRunningApp ? 'is-selected' : '';
        const iconSrc = appIconURL(a.exePath, a.exeName);
        return `<button type="button" class="app-picker-item ${selectedCls}" data-exe="${escapeHtml(a.exeName)}" data-path="${escapeHtml(a.exePath || '')}">
          <span class="app-picker-item-left">
            <img class="app-picker-icon" src="${escapeHtml(iconSrc)}" alt="" onerror="this.style.display='none'" />
            <span class="app-picker-name">${escapeHtml(a.exeName)}</span>
          </span>
          <span class="app-picker-meta">${escapeHtml(t('apps.process_count', { count: a.processCount }))}${escapeHtml(connTxt)}</span>
        </button>`;
      })
      .join('');
  }

  function setRunningAppPickerOpen(open) {
    const dd = $('running-app-dropdown');
    const trig = $('running-app-trigger');
    if (!dd || !trig) return;
    if (open) {
      dd.classList.remove('hidden');
      trig.setAttribute('aria-expanded', 'true');
      state.runningAppSearch = '';
      $('running-app-search').value = '';
      renderRunningAppPicker();
      setTimeout(() => $('running-app-search').focus(), 20);
    } else {
      dd.classList.add('hidden');
      trig.setAttribute('aria-expanded', 'false');
    }
  }

  function resetRunningAppSelection() {
    state.selectedRunningApp = '';
    updateRunningAppTriggerText();
  }

  async function refreshRunningApps(showToast = false) {
    try {
      const apps = await api('GET', '/api/apps/running');
      state.runningApps = apps || [];
      if (state.selectedRunningApp && !state.runningApps.some((a) => a.exeName === state.selectedRunningApp)) {
        state.selectedRunningApp = '';
      }
      renderRunningAppPicker();
      if (showToast) toast(t('toast.apps_found', { count: state.runningApps.length }));
    } catch (err) {
      if (showToast) toast(err.message, 'err');
    }
  }

  async function refreshActiveProxies(showToast = false) {
    try {
      const list = await api('GET', '/api/proxies/active');
      state.activeProxies = list || [];

      const populate = (sel) => {
        if (!sel) return;
        const prev = sel.value;
        sel.innerHTML = '';
        const def = document.createElement('option');
        def.value = '';
        def.textContent = state.activeProxies.length
          ? t('apps.proxy_select', { count: state.activeProxies.length })
          : t('apps.proxy_none');
        sel.appendChild(def);

        for (const p of state.activeProxies) {
          const opt = document.createElement('option');
          opt.value = p.url;
          opt.dataset.scheme = p.scheme;
          opt.dataset.address = p.address;
          opt.textContent = p.label;
          sel.appendChild(opt);
        }
        if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
          sel.value = prev;
        }
      };

      populate($('select-active-proxy'));
      populate($('edit-select-active-proxy'));
      if (showToast) toast(t('toast.proxies_found', { count: state.activeProxies.length }));
    } catch (err) {
      if (showToast) toast(err.message, 'err');
    }
  }

  function appIconURL(exePath, exeName) {
    const params = new URLSearchParams({ token: SESSION_TOKEN });
    if (exePath) params.set('path', exePath);
    if (exeName) params.set('name', exeName);
    return `/api/apps/icon?${params.toString()}`;
  }

  function updateSelectedAppPreview(exeName, exePath) {
    const box = $('selected-app-preview');
    const img = $('selected-app-icon');
    if (!exeName && !exePath) {
      box.classList.add('hidden');
      img.removeAttribute('src');
      return;
    }
    $('selected-app-name').textContent = exeName || exePath;
    $('selected-app-path').textContent = exePath || '';
    img.style.display = 'block';
    img.onerror = () => { img.style.display = 'none'; };
    img.src = appIconURL(exePath, exeName);
    box.classList.remove('hidden');
  }

  function renderLinkStatusPill(res) {
    if (!res) return '';
    if (res.loading) {
      return `<span class="link-status-pill wait">${escapeHtml(t('common.testing'))}</span>`;
    }
    if (res.reachable) {
      const codeTxt = res.statusText || (res.statusCode ? `HTTP ${res.statusCode}` : 'OK');
      return `<span class="link-status-pill ok" dir="ltr" title="${escapeHtml(res.decision?.outboundName || '')}">${escapeHtml(codeTxt)} • ${res.latencyMs}ms</span>`;
    }
    const errTxt = res.error || res.statusText || t('common.failed');
    return `<span class="link-status-pill err" dir="ltr" title="${escapeHtml(errTxt)}">${escapeHtml(errTxt)}</span>`;
  }

  async function runAppLinkTest(appId, host) {
    if (!appId || !host) return;
    if (!state.appLinkTests[appId]) state.appLinkTests[appId] = {};
    state.appLinkTests[appId][host] = { loading: true };
    renderDiscoveredModal();

    try {
      const targetUrl = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(host) ? host : `https://${host}`;
      const res = await api('POST', `/api/apps/${encodeURIComponent(appId)}/test`, { targetUrl });
      state.appLinkTests[appId][host] = res;
    } catch (err) {
      state.appLinkTests[appId][host] = { reachable: false, error: err.message };
    }
    renderDiscoveredModal();
  }

  async function runQuickAppTest() {
    const appId = state.discoveredModalAppId;
    if (!appId) return;
    const btn = $('btn-app-test');
    const out = $('app-test-result');
    const targetUrl = ($('app-test-url').value || '').trim() || 'https://www.google.com/generate_204';

    btn.disabled = true;
    btn.textContent = t('common.testing');
    out.classList.remove('hidden');
    out.innerHTML = `<div style="font-size:12px;color:var(--text-muted)">${escapeHtml(t('common.connecting'))}</div>`;

    try {
      const res = await api('POST', `/api/apps/${encodeURIComponent(appId)}/test`, { targetUrl });
      const statusHtml = res.reachable
        ? `<span class="pill pill-ok" dir="ltr">${escapeHtml(res.statusText || `HTTP ${res.statusCode}`)} (${res.latencyMs}ms)</span>`
        : `<span class="pill pill-err">${escapeHtml(t('common.error'))} (${res.latencyMs || 0}ms)</span>`;
      const outbound = res.decision?.outboundName || actionLabel(res.decision?.action);
      out.innerHTML = `
        <div class="test-kv">
          <span>${escapeHtml(t('apps.test_status'))}</span><strong>${statusHtml}</strong>
          <span>${escapeHtml(t('apps.test_outbound'))}</span><strong class="mono">${escapeHtml(outbound || '-')}</strong>
          <span>${escapeHtml(t('apps.test_url'))}</span><strong class="mono">${escapeHtml(res.targetUrl || targetUrl)}</strong>
          ${res.error ? `<span>${escapeHtml(t('apps.test_err'))}</span><strong style="color:var(--accent-red)">${escapeHtml(res.error)}</strong>` : ''}
        </div>
      `;
    } catch (err) {
      out.innerHTML = `<div style="color:var(--accent-red);font-size:12px">${escapeHtml(err.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = t('modal.disc_test_btn');
    }
  }

  function renderDiscoveredModal() {
    const modal = $('modal-app-discovered');
    if (!modal || modal.classList.contains('hidden') || !state.discoveredModalAppId) return;

    const app = (state.snapshot?.appRules || []).find((a) => a.id === state.discoveredModalAppId);
    if (!app) {
      modal.classList.add('hidden');
      state.discoveredModalAppId = '';
      return;
    }

    $('discovered-modal-title').textContent = t('apps.disc_title_app', { name: app.name || app.exeName });
    const routeMeta = app.proxyUrl ? app.proxyUrl : actionLabel(app.action);
    $('discovered-modal-sub').textContent = `${app.exePath || app.exeName} • ${routeMeta}`;

    const q = state.discoveredSearch.trim().toLowerCase();
    const filterList = (items) => (items || []).filter((x) => !q || x.toLowerCase().includes(q));

    const children = filterList(app.childProcesses);
    const domains = filterList(app.discoveredDomains);
    const ips = filterList(app.discoveredIps);
    const linkResults = state.appLinkTests[app.id] || {};

    const renderLinkRows = (items, isIP) => `
      <div class="discovered-link-list">
        ${items
          .map(
            (host) => `<div class="discovered-link-row">
              <div class="discovered-link-main">
                <span class="discovered-link-host ${isIP ? 'is-ip' : ''}" data-copy="${escapeHtml(host)}" title="${escapeHtml(t('common.copy_title'))}">${escapeHtml(host)}</span>
              </div>
              <div class="discovered-link-actions">
                ${renderLinkStatusPill(linkResults[host])}
                <button type="button" class="btn btn-ghost btn-xs app-link-test" data-host="${escapeHtml(host)}">${escapeHtml(t('cfg.btn_test'))}</button>
              </div>
            </div>`
          )
          .join('')}
      </div>`;

    const sections = [];
    if (children.length > 0) {
      sections.push(`<div>
        <div class="discovered-group-title">${escapeHtml(t('apps.disc_children'))} <span class="count-badge">${children.length}</span></div>
        <div class="chip-list">${children.map((c) => `<span class="mini-pill child">${escapeHtml(c)}</span>`).join('')}</div>
      </div>`);
    }
    sections.push(`<div>
      <div class="discovered-group-title">${escapeHtml(t('apps.disc_domains'))} <span class="count-badge">${domains.length}</span></div>
      ${domains.length ? renderLinkRows(domains, false) : `<div style="font-size:12px;color:var(--text-muted)">${escapeHtml(t('apps.disc_no_domains'))}</div>`}
    </div>`);
    sections.push(`<div>
      <div class="discovered-group-title">${escapeHtml(t('apps.disc_ips'))} <span class="count-badge">${ips.length}</span></div>
      ${ips.length ? renderLinkRows(ips, true) : `<div style="font-size:12px;color:var(--text-muted)">${escapeHtml(t('apps.disc_no_ips'))}</div>`}
    </div>`);

    $('discovered-modal-content').innerHTML = sections.join('');
  }

  function renderAppRules(s) {
    const list = s.appRules || [];
    $('apps-count').textContent = String(list.length);
    const tbody = $('apps-tbody');
    tbody.innerHTML = '';

    if (list.length === 0) {
      $('apps-empty').classList.remove('hidden');
      return;
    }
    $('apps-empty').classList.add('hidden');

    for (const a of list) {
      const tr = document.createElement('tr');
      if (!a.enabled) tr.className = 'disabled-row';

      const statusPill = a.running
        ? `<span class="pill pill-ok" style="padding:1px 8px;font-size:11px">${escapeHtml(t('apps.running_pill', { procs: a.matchedPidsCount, conns: a.activeConns ? ' • ' + t('apps.conn_count', { count: a.activeConns }) : '' }))}</span>`
        : `<span class="pill pill-muted" style="padding:1px 8px;font-size:11px">${escapeHtml(t('apps.closed_pill'))}</span>`;

      const allChildren = a.childProcesses || [];
      const shownChildren = allChildren.slice(0, 2);
      const extraChildren = allChildren.length - shownChildren.length;
      const childrenHtml = allChildren.length
        ? `<div class="chip-list">
            ${shownChildren.map((c) => `<span class="mini-pill child">${escapeHtml(c)}</span>`).join('')}
            ${extraChildren > 0 ? `<button type="button" class="mini-pill more app-view-discovered" data-id="${escapeHtml(a.id)}" title="${escapeHtml(t('apps.show_all_children', { count: allChildren.length }))}">+${extraChildren}</button>` : ''}
          </div>`
        : '';

      const domains = a.discoveredDomains || [];
      const ips = a.discoveredIps || [];
      const totalCount = domains.length + ips.length;
      let discoveredHtml = `<div class="discovered-summary">
        <span style="font-size:12px;color:var(--text-muted)">${escapeHtml(t('apps.waiting_traffic'))}</span>
        <button type="button" class="btn btn-ghost btn-xs app-view-discovered" data-id="${escapeHtml(a.id)}">${escapeHtml(t('cfg.btn_test'))}</button>
      </div>`;
      if (totalCount > 0) {
        discoveredHtml = `<div class="discovered-summary">
          <span class="count-badge">${escapeHtml(t('apps.domains_ips_count', { domains: domains.length, ips: ips.length }))}</span>
          <button type="button" class="btn btn-ghost btn-xs app-view-discovered" data-id="${escapeHtml(a.id)}">${escapeHtml(t('apps.show_test'))}</button>
        </div>`;
      }

      const iconSrc = appIconURL(a.exePath, a.exeName);
      const fallbackLetter = escapeHtml((a.exeName || 'A').charAt(0));

      tr.innerHTML = `
        <td>
          <label class="switch">
            <input type="checkbox" class="app-toggle" data-id="${escapeHtml(a.id)}" ${a.enabled ? 'checked' : ''} />
            <span class="slider"></span>
          </label>
        </td>
        <td>
          <div style="display:flex;align-items:center;gap:10px" title="${escapeHtml(a.exePath || a.exeName)}">
            <div class="app-icon-wrap">
              <img class="app-icon-img" src="${escapeHtml(iconSrc)}" alt="" onerror="this.style.display='none';this.nextElementSibling.style.display='block'" />
              <span class="app-icon-fallback" style="display:none">${fallbackLetter}</span>
            </div>
            <div>
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <strong class="mono">${escapeHtml(a.exeName)}</strong>
                ${statusPill}
              </div>
              ${childrenHtml}
            </div>
          </div>
        </td>
        <td>
          <button type="button" class="action-toggle app-action action-${escapeHtml(a.action)}" data-id="${escapeHtml(a.id)}" data-action="${escapeHtml(a.action)}">
            ${actionLabel(a.action)}
          </button>
          ${a.action === 'proxy' && a.proxyUrl ? `<div class="sub-meta" style="margin-top:4px;color:var(--accent-amber)">${escapeHtml(a.proxyUrl)}</div>` : ''}
          ${
            a.action === 'config'
              ? `<div class="sub-meta" style="margin-top:4px;color:var(--accent-cyan)">${escapeHtml(
                  a.configMode === 'specific'
                    ? (a.activeConfigName ? t('apps.mode_label_specific', { name: a.activeConfigName }) : t('apps.mode_label_specific_default'))
                    : a.configMode === 'fastest'
                    ? (a.activeConfigName ? t('apps.mode_label_fastest', { name: a.activeConfigName, geo: a.activeConfigGeo ? ' (' + a.activeConfigGeo + ')' : '' }) : t('apps.mode_label_fastest_default'))
                    : (a.activeConfigName ? t('apps.mode_label_auto', { name: a.activeConfigName, geo: a.activeConfigGeo ? ' (' + a.activeConfigGeo + ')' : '' }) : t('apps.mode_label_auto_default'))
                )}</div>`
              : ''
          }
        </td>
        <td>${discoveredHtml}</td>
        <td>
          ${
            a.running
              ? `<button type="button" class="btn-launch-proxy is-restart app-launch" data-id="${escapeHtml(a.id)}" data-running="1" title="${escapeHtml(t('apps.relaunch_title'))}">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
                  <span>${escapeHtml(t('apps.relaunch_proxy'))}</span>
                </button>`
              : `<button type="button" class="btn-launch-proxy app-launch" data-id="${escapeHtml(a.id)}" title="${escapeHtml(t('apps.launch_title'))}">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M8 5v14l11-7z"/></svg>
                  <span>${escapeHtml(t('apps.launch_proxy'))}</span>
                </button>`
          }
        </td>
        <td>
          <div style="display:flex;align-items:center;gap:5px">
            <button type="button" class="btn-icon-edit app-edit" data-id="${escapeHtml(a.id)}">${escapeHtml(t('apps.edit'))}</button>
            <button type="button" class="btn-icon-del app-del" data-id="${escapeHtml(a.id)}">${escapeHtml(t('apps.delete'))}</button>
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    }
  }

  function renderAdaptersAndSettings(s) {
    if (!state.settingsDirty) {
      const buildOptions = (sel, selectedName, autoLabel) => {
        sel.innerHTML = '';
        const autoOpt = document.createElement('option');
        autoOpt.value = '';
        autoOpt.textContent = autoLabel;
        sel.appendChild(autoOpt);

        for (const a of s.adapters || []) {
          const opt = document.createElement('option');
          opt.value = a.name;
          const statusTxt = a.isUp ? t('common.up') : t('common.down');
          const ipTxt = a.ipv4Addrs?.length ? ` | ${a.ipv4Addrs[0]}` : '';
          opt.textContent = `[${statusTxt}] ${a.name} (${a.kind})${ipTxt}`;
          sel.appendChild(opt);
        }
        sel.value = selectedName || '';
      };

      buildOptions($('select-tunnel'), s.tunnelAdapter ? s.tunnelAdapter.name : '', t('settings.auto_tunnel'));
      buildOptions($('select-direct'), s.directAdapter ? s.directAdapter.name : '', t('settings.auto_direct'));

      if (document.activeElement !== $('input-listen')) {
        $('input-listen').value = s.listenAddr || '127.0.0.1:10908';
      }
      if (document.activeElement !== $('input-direct-dns')) {
        $('input-direct-dns').value = s.directDns || '';
      }
      if (document.activeElement !== $('input-upstream')) {
        $('input-upstream').value = s.upstreamTunnelUrl || '';
      }
      $('select-default-action').value = s.defaultAction || 'tunnel';
      $('chk-auto-start').checked = !!s.autoStartProxy;
      if ($('chk-start-windows')) $('chk-start-windows').checked = !!s.startWithWindows;
      if ($('chk-start-minimized')) $('chk-start-minimized').checked = !!s.startMinimized;
      if ($('chk-auto-connect')) $('chk-auto-connect').checked = !!s.autoConnectOnLaunch;
      if ($('chk-auto-update-check')) {
        $('chk-auto-update-check').checked = s.autoUpdateCheckEnabled !== false;
      }
      if ($('select-language')) {
        $('select-language').value = s.language || 'en';
      }
      if ($('select-theme')) {
        $('select-theme').value = s.theme || getCurrentTheme();
      }
    }
    if ($('app-version-badge')) {
      $('app-version-badge').textContent = `v${s.appVersion || '1.0.0'}`;
    }
    updateHeaderUpdateBadge();

    if (s.tunnelAdapter) {
      const tun = s.tunnelAdapter;
      $('tunnel-meta').textContent = `${tun.isUp ? 'UP' : 'DOWN'} • #${tun.index} • IP: ${(tun.ipv4Addrs || []).join(', ') || '-'}`;
    } else {
      $('tunnel-meta').textContent = t('settings.no_tunnel_nic');
    }

    if (s.directAdapter) {
      const d = s.directAdapter;
      const gw = (d.gateways || []).join(', ') || '-';
      $('direct-meta').textContent = `${d.isUp ? 'UP' : 'DOWN'} • #${d.index} • IP: ${(d.ipv4Addrs || []).join(', ') || '-'} • GW: ${gw}`;
    } else {
      $('direct-meta').textContent = t('settings.no_direct_nic');
    }
  }

  function resolveBridgeServiceType(b) {
    const explicit = String(b.serviceType || '').trim().toLowerCase();
    if (explicit && explicit !== 'auto') return explicit;
    const name = String(b.name || '').toLowerCase();
    const port = String(b.targetPort || '').trim();
    if (/\b(ssms|mssql|sql)\b|sqlserver/.test(name) || port === '1433') return 'ssms';
    if (/\b(ssh|sftp)\b|-ssh|ssh-/.test(name) || port === '22') return 'ssh';
    if (/\b(rdp|mstsc)\b|remote/.test(name) || port === '3389') return 'rdp';
    return 'tcp';
  }

  function renderBridges(s) {
    const list = s.bridges || [];
    $('bridges-count').textContent = String(list.length);
    const tbody = $('bridges-tbody');
    if (state.bridgeDropdownOpen || (document.activeElement && tbody.contains(document.activeElement) && document.activeElement.classList.contains('bridge-type-select'))) {
      return;
    }
    const sig = JSON.stringify({
      lang: window.VexelI18n?.getLang() || 'en',
      list,
      tests: state.bridgeTests,
    });
    if (sig === state.bridgeRenderSig) {
      return;
    }
    state.bridgeRenderSig = sig;
    tbody.innerHTML = '';

    if (list.length === 0) {
      $('bridges-empty').classList.remove('hidden');
      return;
    }
    $('bridges-empty').classList.add('hidden');

    for (const b of list) {
      const tr = document.createElement('tr');
      if (!b.enabled) tr.className = 'disabled-row';

      const svcType = resolveBridgeServiceType(b);
      const colonIdx = String(b.listenAddr || '').lastIndexOf(':');
      const lHost = colonIdx > 0 ? b.listenAddr.slice(0, colonIdx) : '127.0.0.1';
      const lPort = colonIdx > 0 ? b.listenAddr.slice(colonIdx + 1) : '';
      const ssmsFmt = b.listenAddr.replace(':', ',');

      let extraChip = '';
      if (svcType === 'ssms') {
        extraChip = `<button type="button" class="copy-chip bridge-copy" data-copy="${escapeHtml(ssmsFmt)}" title="${escapeHtml(t('bridge.ssms_title'))}" style="margin-inline-start:4px">SSMS: ${escapeHtml(ssmsFmt)}</button>`;
      } else if (svcType === 'ssh') {
        const sshCmd = lPort ? `ssh -p ${lPort} ${lHost}` : `ssh ${lHost}`;
        extraChip = `<button type="button" class="copy-chip bridge-copy" data-copy="${escapeHtml(sshCmd)}" title="${escapeHtml(t('bridge.ssh_title'))}" style="margin-inline-start:4px">${escapeHtml(sshCmd)}</button>`;
      } else if (svcType === 'rdp') {
        const rdpCmd = `mstsc /v:${b.listenAddr}`;
        extraChip = `<button type="button" class="copy-chip bridge-copy" data-copy="${escapeHtml(rdpCmd)}" title="${escapeHtml(t('bridge.rdp_title'))}" style="margin-inline-start:4px">${escapeHtml(rdpCmd)}</button>`;
      }

      const rawType = String(b.serviceType || 'auto').toLowerCase() || 'auto';
      const typeOptions = [
        ['auto', `${t('bridge.type_auto')} (${svcType.toUpperCase()})`],
        ['tcp', t('bridge.type_tcp')],
        ['ssh', t('bridge.type_ssh')],
        ['ssms', t('bridge.type_ssms')],
        ['rdp', t('bridge.type_rdp')],
      ]
        .map(([val, lbl]) => `<option value="${val}" ${rawType === val ? 'selected' : ''}>${escapeHtml(lbl)}</option>`)
        .join('');

      const statusBadge = b.running
        ? `<span class="pill pill-ok" style="padding:2px 9px">${escapeHtml(t('bridge.status_running'))}</span>`
        : b.error
          ? `<span class="pill pill-danger" style="padding:2px 9px" title="${escapeHtml(b.error)}">${escapeHtml(t('core.status_error'))}</span>`
          : `<span class="pill pill-muted" style="padding:2px 9px">${escapeHtml(t('bridge.status_stopped'))}</span>`;

      const livePill = b.activeConns > 0
        ? `<span class="bridge-live-pill">${escapeHtml(t('bridge.live_active', { active: b.activeConns }))}</span>`
        : '';

      const hasTraffic = (b.totalConns || 0) > 0 || (b.bytesSent || 0) > 0 || (b.bytesRecv || 0) > 0 || b.lastOutbound;
      const metricsRow = hasTraffic
        ? `<div class="bridge-metrics">
            <span>${escapeHtml(t('bridge.live_total', { total: b.totalConns || 0 }))}</span>
            <span class="mono" dir="ltr">↑${escapeHtml(formatBytes(b.bytesSent || 0))} ↓${escapeHtml(formatBytes(b.bytesRecv || 0))}</span>
            ${b.lastOutbound ? `<span class="bridge-route-tag mono" dir="ltr">${escapeHtml(b.lastOutbound)}${b.lastLocalIp ? ' • ' + escapeHtml(b.lastLocalIp) : ''}</span>` : ''}
          </div>`
        : '';

      const testState = state.bridgeTests[b.id];
      const isTesting = !!(testState && testState.loading);
      let probeRow = '';
      if (testState && !testState.loading) {
        if (testState.reachable) {
          const outDesc = testState.outboundName
            ? `${testState.outboundName}${testState.outboundLocalIp ? ' (' + testState.outboundLocalIp + ')' : ''}`
            : actionLabel(b.action);
          const listenWarn = testState.listenRunning === false ? ` • ${t('bridge.listen_down')}` : '';
          probeRow = `<div class="bridge-probe-res ok mono" dir="ltr">OK • ${escapeHtml(String(testState.latencyMs))}ms • ${escapeHtml(outDesc)}${escapeHtml(listenWarn)}</div>`;
        } else if (testState.error) {
          probeRow = `<div class="bridge-probe-res err" title="${escapeHtml(testState.error)}">${escapeHtml(testState.error)}</div>`;
        }
      } else if (!testState && b.lastError) {
        probeRow = `<div class="bridge-probe-res err" title="${escapeHtml(b.lastError)}">${escapeHtml(b.lastError)}</div>`;
      }

      tr.innerHTML = `
        <td>
          <label class="switch">
            <input type="checkbox" class="bridge-toggle" data-id="${escapeHtml(b.id)}" ${b.enabled ? 'checked' : ''} />
            <span class="slider"></span>
          </label>
        </td>
        <td>
          <div class="bridge-name-cell">
            <strong>${escapeHtml(b.name)}</strong>
            <select class="bridge-type-select type-${escapeHtml(svcType)}" data-id="${escapeHtml(b.id)}" title="${escapeHtml(t('bridge.type_label'))}">${typeOptions}</select>
          </div>
        </td>
        <td>
          <button type="button" class="copy-chip bridge-copy" data-copy="${escapeHtml(b.listenAddr)}" title="${escapeHtml(t('common.copy_title'))}">${escapeHtml(b.listenAddr)}</button>${extraChip}
        </td>
        <td class="mono">${escapeHtml(b.targetHost)}:${escapeHtml(b.targetPort)}</td>
        <td>
          <button type="button" class="action-toggle bridge-action action-${escapeHtml(b.action)}" data-id="${escapeHtml(b.id)}" data-action="${escapeHtml(b.action)}">
            ${actionLabel(b.action)}
          </button>
        </td>
        <td>
          <div class="bridge-status-cell">
            <div class="bridge-status-top">${statusBadge}${livePill}</div>
            ${metricsRow}
            ${probeRow}
          </div>
        </td>
        <td>
          <div class="bridge-actions">
            <button type="button" class="btn btn-ghost btn-xs bridge-test ${isTesting ? 'is-loading' : ''}" data-id="${escapeHtml(b.id)}" ${isTesting ? 'disabled' : ''}>
              ${isTesting ? `<span class="btn-spinner" aria-hidden="true"></span><span>${escapeHtml(t('bridge.testing'))}</span>` : escapeHtml(t('bridge.btn_test'))}
            </button>
            <button type="button" class="btn-icon-del bridge-del" data-id="${escapeHtml(b.id)}">${escapeHtml(t('bridge.th_delete'))}</button>
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    }
  }

  // Country directories with IPv4 data in ipverse/country-ip-blocks.
  const countryCodes = `
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BY BZ
    CA CD CF CG CH CI CK CL CM CN CO CR CU CV CW CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FK FM FO FR
    GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
    KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ
    MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PR PS PT PW PY QA
    RE RO RS RU RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TG TH TJ TK TL TM TN TO TR TT TV
    TW TZ UA UG US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
  `.trim().split(/\s+/);
  let countryNames = new Map();
  const normalizeCountry = value => value.trim().toLowerCase().normalize('NFD')
    .replace(/\p{M}/gu, '').replace(/ي/g, 'ی').replace(/ك/g, 'ک').replace(/[\s\u200c-]+/g, ' ');
  const regionNames = ['en', 'fa'].map(lang => new Intl.DisplayNames([lang], { type: 'region' }));
  const countryKeywords = new Map(countryCodes.map(code => [
    code, [code, ...regionNames.map(names => names.of(code))].map(normalizeCountry),
  ]));

  function renderCountryOptions() {
    const select = $('rule-country');
    const lang = window.VexelI18n.getLang();
    if (select.dataset.lang === lang) return;
    const names = new Intl.DisplayNames([lang], { type: 'region' });
    countryNames = new Map(countryCodes.map(code => [code, names.of(code)])
      .sort((a, b) => a[1].localeCompare(b[1], lang)));
    select.dataset.lang = lang;
    updateCountryTrigger();
    if (!$('country-dropdown').classList.contains('hidden')) filterCountries();
  }

  function updateCountryTrigger() {
    const code = $('rule-country').value;
    $('country-trigger-text').textContent = code ? `${countryNames.get(code)} (${code})` : t('rules.country_choose');
  }

  function filterCountries() {
    const list = $('country-list');
    const query = normalizeCountry($('rule-country-search').value);
    const matches = [...countryNames].filter(([code]) =>
      countryKeywords.get(code).some(name => name.includes(query)));
    const exact = matches.findIndex(([code]) => countryKeywords.get(code).includes(query));
    if (exact > 0) matches.unshift(matches.splice(exact, 1)[0]);
    const selected = $('rule-country').value;
    list.innerHTML = matches.map(([code, name]) =>
      `<button type="button" class="app-picker-item${code === selected ? ' is-selected' : ''}" data-code="${code}">
        <span>${escapeHtml(name)}</span><span class="app-picker-meta">${code}</span>
      </button>`).join('') || `<div class="app-picker-empty">${escapeHtml(t('rules.country_none'))}</div>`;
    list.scrollTop = 0;
  }

  function setCountryPickerOpen(open) {
    $('country-dropdown').classList.toggle('hidden', !open);
    $('rule-country').setAttribute('aria-expanded', String(open));
    if (open) {
      $('rule-country-search').value = '';
      filterCountries();
      $('rule-country-search').focus();
    }
  }

  function renderRules(s) {
    renderCountryOptions();
    const rules = s.rules || [];
    $('rules-count').textContent = String(rules.length);

    const q = state.search.trim().toLowerCase();
    const filtered = rules.filter((r) => {
      if (state.filter !== 'all' && r.action !== state.filter) return false;
      if (q) {
        const hay = `${r.target} ${countryNames.get(r.target) || ''} ${r.note || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const tbody = $('rules-tbody');
    tbody.innerHTML = '';

    if (filtered.length === 0) {
      $('rules-empty').classList.remove('hidden');
      return;
    }
    $('rules-empty').classList.add('hidden');

    for (const r of filtered) {
      const tr = document.createElement('tr');
      if (!r.enabled) tr.className = 'disabled-row';
      const country = r.targetKind === 'country';
      const rangeInfo = r.countryCount ? t('rules.country_ranges', { count: r.countryCount }) : t('rules.country_missing');

      tr.innerHTML = `
        <td>
          <label class="switch">
            <input type="checkbox" class="rule-toggle" data-id="${escapeHtml(r.id)}" ${r.enabled ? 'checked' : ''} />
            <span class="slider"></span>
          </label>
        </td>
        <td>
          ${country ? escapeHtml(countryNames.get(r.target)) : ''}
          <span class="mono">${escapeHtml(r.target)}</span>
          <span class="kind-tag" style="margin-inline-start:6px">${escapeHtml(country ? t('rules.country') : r.targetKind)}</span>
          ${country ? `<div class="sub-meta">${escapeHtml(rangeInfo)}</div>` : ''}
          ${r.customIp ? `<span class="mini-pill ip" style="margin-inline-start:6px" title="${escapeHtml(t('rules.custom_ip_title'))}">→ ${escapeHtml(r.customIp)}</span>` : ''}
        </td>
        <td>
          <button type="button" class="action-toggle rule-action action-${escapeHtml(r.action)}" data-id="${escapeHtml(r.id)}" data-action="${escapeHtml(r.action)}" data-kind="${escapeHtml(r.targetKind)}">
            ${actionLabel(r.action)}
          </button>
        </td>
        <td>${escapeHtml(r.note || '—')}</td>
        <td>
          <div style="display:flex;align-items:center;gap:5px">
            <button type="button" class="btn-icon-edit rule-edit" data-id="${escapeHtml(r.id)}">${escapeHtml(t('rules.edit'))}</button>
            <button type="button" class="btn-icon-del rule-del" data-id="${escapeHtml(r.id)}">${escapeHtml(t('rules.delete'))}</button>
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    }
  }

  function renderLogs(s) {
    const logs = s.recentLogs || [];
    $('logs-count').textContent = String(logs.length);

    const tbody = $('logs-tbody');
    tbody.innerHTML = '';

    if (logs.length === 0) {
      $('logs-empty').classList.remove('hidden');
      return;
    }
    $('logs-empty').classList.add('hidden');

    for (const l of logs) {
      const tr = document.createElement('tr');
      const pillClass =
        l.action === 'direct' ? 'pill-ok' : l.action === 'tunnel' ? 'pill-tunnel' : l.action === 'proxy' ? 'pill-warn' : 'pill-danger';
      const targetStr = `${l.targetHost}:${l.targetPort}`;
      const procSub = l.processName ? `<div class="sub-meta" style="color:var(--accent-indigo)">${escapeHtml(l.processName)}</div>` : '';
      const ipSub = l.resolvedIp && l.resolvedIp !== l.targetHost ? `<div class="sub-meta">${escapeHtml(l.resolvedIp)}</div>` : '';
      const errSub = l.error ? `<div class="sub-meta" style="color:var(--accent-red)">${escapeHtml(l.error)}</div>` : '';
      const transfer = l.status === 'active'
        ? `<span class="pill pill-ok" style="padding:2px 8px">${escapeHtml(t('common.active'))}</span>`
        : `<span class="mono">${formatBytes((l.bytesSent || 0) + (l.bytesReceived || 0))} • ${l.durationMs || 0}ms</span>`;

      tr.innerHTML = `
        <td class="mono">${escapeHtml(formatTime(l.timestamp))}</td>
        <td><span class="kind-tag">${escapeHtml(l.protocol)}</span></td>
        <td>
          <div class="mono">${escapeHtml(targetStr)}</div>
          ${procSub}
          ${ipSub}
          ${errSub}
        </td>
        <td><span class="pill ${pillClass}" style="padding:2px 9px">${actionLabel(l.action)}</span></td>
        <td>
          <div>${escapeHtml(l.outboundName || '—')}</div>
          ${l.outboundLocalIp ? `<div class="sub-meta">${escapeHtml(l.outboundLocalIp)}</div>` : ''}
        </td>
        <td>${transfer}</td>
        <td>
          <div class="quick-btns">
            <button type="button" class="btn btn-ghost btn-xs quick-rule" data-host="${escapeHtml(l.targetHost)}" data-action="direct">${escapeHtml(t('logs.quick_direct'))}</button>
            <button type="button" class="btn btn-ghost btn-xs quick-rule" data-host="${escapeHtml(l.targetHost)}" data-action="tunnel">${escapeHtml(t('logs.quick_tunnel'))}</button>
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    }
  }

  // Local/LAN Bypass 1-click toggle
  $('chk-bypass-local').addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      const snap = await api('POST', '/api/bypass-local', { enabled });
      state.snapshot = snap;
      renderAll();
      toast(enabled ? t('toast.lan_on') : t('toast.lan_off'));
    } catch (err) {
      toast(err.message, 'err');
      await refreshStatus();
    }
  });

  // Transparent Session Mode toggle
  $('chk-transparent').addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      const snap = await api('POST', '/api/transparent', { enabled });
      state.snapshot = snap;
      renderAll();
      toast(enabled ? t('toast.winroute_on') : t('toast.winroute_off'));
    } catch (err) {
      toast(err.message, 'warn');
      await refreshStatus();
    }
  });

  $('btn-elevate').addEventListener('click', async () => {
    try {
      await api('POST', '/api/elevate');
      toast(t('toast.elevating'), 'warn');
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  const bindSvcAction = (btnId, endpoint, toastKey) => {
    const btn = $(btnId);
    if (!btn) return;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const snap = await api('POST', endpoint);
        state.snapshot = snap;
        renderAll();
        toast(t(toastKey));
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });
  };
  bindSvcAction('btn-svc-install', '/api/service/install', 'toast.svc_installed');
  bindSvcAction('btn-svc-uninstall', '/api/service/uninstall', 'toast.svc_uninstalled');
  bindSvcAction('btn-svc-start', '/api/service/start', 'toast.svc_started');
  bindSvcAction('btn-svc-stop', '/api/service/stop', 'toast.svc_stopped');

  $('btn-header-svc-action')?.addEventListener('click', async () => {
    const btn = $('btn-header-svc-action');
    const action = btn.dataset.svcAction || 'install';
    const routes = {
      install: ['/api/service/install', 'toast.svc_installed'],
      start: ['/api/service/start', 'toast.svc_started'],
      restart: ['/api/service/restart', 'toast.svc_restarted'],
    };
    const [endpoint, toastKey] = routes[action] || routes.install;
    btn.disabled = true;
    btn.classList.add('is-busy');
    try {
      const snap = await api('POST', endpoint);
      state.snapshot = snap;
      renderAll();
      toast(t(toastKey));
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.classList.remove('is-busy');
    }
  });

  $('btn-disconnect-external')?.addEventListener('click', async () => {
    const btn = $('btn-disconnect-external');
    if (!btn || btn.disabled) return;
    const extName = btn.dataset.extName || 'VPN';
    btn.disabled = true;
    btn.classList.add('is-busy');
    try {
      const snap = await api('POST', '/api/external/disconnect');
      state.snapshot = snap;
      renderAll();
      toast(t('toast.ext_disconnected', { name: extName }));
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.classList.remove('is-busy');
    }
  });

  ['select-tunnel', 'select-direct', 'input-listen', 'select-default-action', 'input-direct-dns', 'input-upstream', 'chk-auto-start'].forEach((id) => {
    $(id).addEventListener('input', () => { state.settingsDirty = true; });
    $(id).addEventListener('change', () => { state.settingsDirty = true; });
  });

  const buildSettingsPayload = (overrides = {}) => ({
    listenAddr: $('input-listen').value.trim(),
    defaultAction: $('select-default-action').value,
    tunnelAdapterName: $('select-tunnel').value,
    directAdapterName: $('select-direct').value,
    directDns: $('input-direct-dns').value.trim(),
    upstreamTunnelUrl: $('input-upstream').value.trim(),
    autoStartProxy: $('chk-auto-start').checked,
    bypassLocalNetworks: $('chk-bypass-local').checked,
    transparentEnabled: $('chk-transparent').checked,
    language: $('select-language')?.value || 'en',
    theme: $('select-theme')?.value || getCurrentTheme(),
    autoUpdateCheckEnabled: $('chk-auto-update-check')?.checked ?? true,
    startWithWindows: !!$('chk-start-windows')?.checked,
    startMinimized: !!$('chk-start-minimized')?.checked,
    autoConnectOnLaunch: !!$('chk-auto-connect')?.checked,
    ...overrides,
  });

  ['chk-start-windows', 'chk-start-minimized', 'chk-auto-connect'].forEach((id) => {
    $(id)?.addEventListener('change', async () => {
      try {
        const snap = await api('PUT', '/api/settings', buildSettingsPayload());
        state.settingsDirty = false;
        state.snapshot = snap;
        renderAll();
        toast(t('toast.saved'));
      } catch (err) {
        toast(err.message, 'err');
        await refreshStatus();
      }
    });
  });

  async function persistTheme(nextTheme, showToast = true) {
    const clean = nextTheme === 'light' ? 'light' : 'dark';
    applyTheme(clean);
    if (state.snapshot) {
      state.snapshot.theme = clean;
    }
    try {
      const snap = await api('PUT', '/api/settings', buildSettingsPayload({ theme: clean }));
      state.settingsDirty = false;
      state.snapshot = snap;
      renderAll();
      if (showToast) {
        toast(t(clean === 'light' ? 'toast.theme_light' : 'toast.theme_dark'));
      }
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  $('btn-theme-toggle')?.addEventListener('click', () => {
    const next = getCurrentTheme() === 'light' ? 'dark' : 'light';
    void persistTheme(next, true);
  });

  $('select-theme')?.addEventListener('change', (e) => {
    void persistTheme(e.target.value, true);
  });

  $('select-language')?.addEventListener('change', async (e) => {
    const lang = e.target.value;
    if (window.VexelI18n) {
      window.VexelI18n.setLang(lang);
    }
    renderAll();
    try {
      const snap = await api('PUT', '/api/settings', buildSettingsPayload({ language: lang }));
      state.settingsDirty = false;
      state.snapshot = snap;
      renderAll();
      toast(t('toast.saved'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('btn-save-settings').addEventListener('click', async () => {
    try {
      const snap = await api('PUT', '/api/settings', buildSettingsPayload());
      state.settingsDirty = false;
      state.snapshot = snap;
      renderAll();
      toast(t('toast.saved'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('btn-refresh-adapters').addEventListener('click', async () => {
    state.settingsDirty = false;
    await refreshStatus();
    toast(t('toast.adapters_refreshed'));
  });

  $('btn-copy-addr').addEventListener('click', () => {
    copyText($('listen-addr-label').textContent, t('settings.local_proxy'));
  });

  $('btn-full-exit').addEventListener('click', async () => {
    try {
      await api('POST', '/api/app/exit');
    } catch {
      // App is shutting down
    }
  });

  $('btn-toggle-gateway').addEventListener('click', async () => {
    const running = state.snapshot?.running;
    try {
      const snap = await api('POST', running ? '/api/gateway/stop' : '/api/gateway/start');
      state.snapshot = snap;
      renderAll();
      toast(running ? t('toast.proxy_toggled_off') : t('toast.proxy_toggled_on'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // App Split-Tunneling picker, file browse, active proxy picker, form & table actions
  $('btn-refresh-apps').addEventListener('click', () => refreshRunningApps(true));
  $('btn-refresh-proxies').addEventListener('click', () => refreshActiveProxies(true));

  $('btn-browse-exe').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/apps/browse');
      if (res.exePath) {
        $('input-app-exe').value = res.exeName || res.exePath;
        $('input-app-exe').dataset.exePath = res.exePath;
        resetRunningAppSelection();
        updateSelectedAppPreview(res.exeName, res.exePath);
        toast(t('toast.file_selected', { name: res.exeName }));
      }
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('select-active-proxy').addEventListener('change', (e) => {
    const sel = e.target;
    const opt = sel.options[sel.selectedIndex];
    if (sel.value && opt) {
      $('select-app-proxy-type').value = opt.dataset.scheme || 'socks5';
      $('input-app-proxy-addr').value = opt.dataset.address || '';
      $('select-app-action').value = 'proxy';
    }
  });

  $('edit-select-active-proxy').addEventListener('change', (e) => {
    const sel = e.target;
    const opt = sel.options[sel.selectedIndex];
    if (sel.value && opt) {
      $('edit-app-proxy-type').value = opt.dataset.scheme || 'socks5';
      $('edit-app-proxy-addr').value = opt.dataset.address || '';
      $('edit-app-action').value = 'proxy';
    }
  });

  $('running-app-trigger').addEventListener('click', () => {
    const isOpen = !$('running-app-dropdown').classList.contains('hidden');
    setRunningAppPickerOpen(!isOpen);
  });

  $('running-app-search').addEventListener('input', (e) => {
    state.runningAppSearch = e.target.value;
    renderRunningAppPicker();
  });

  $('running-app-search').addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      setRunningAppPickerOpen(false);
    }
  });

  $('running-app-list').addEventListener('click', (e) => {
    const item = e.target.closest('.app-picker-item');
    if (!item) return;
    const exeName = item.dataset.exe || '';
    const exePath = item.dataset.path || '';
    state.selectedRunningApp = exeName;
    $('input-app-exe').value = exeName;
    $('input-app-exe').dataset.exePath = exePath;
    updateSelectedAppPreview(exeName, exePath);
    updateRunningAppTriggerText();
    setRunningAppPickerOpen(false);
  });

  document.addEventListener('click', (e) => {
    if (!e.target.closest('#running-app-picker')) {
      setRunningAppPickerOpen(false);
    }
  });

  $('input-app-exe').addEventListener('input', (e) => {
    $('input-app-exe').dataset.exePath = '';
    updateSelectedAppPreview(e.target.value.trim(), '');
  });

  $('form-add-app').addEventListener('submit', async (e) => {
    e.preventDefault();
    const exeInput = $('input-app-exe');
    const exeName = exeInput.value.trim();
    if (!exeName) return;
    const action = $('select-app-action').value;
    const proxyUrl = buildProxyURL($('select-app-proxy-type').value, $('input-app-proxy-addr').value);
    try {
      await api('POST', '/api/apps', {
        exeName,
        exePath: exeInput.dataset.exePath || '',
        action,
        proxyUrl,
        configMode: action === 'config' ? $('select-app-config-mode').value : '',
        configId: action === 'config' ? $('select-app-config-id').value : '',
        configTestUrl: action === 'config' ? $('input-app-test-url').value.trim() : '',
        includeChildren: $('chk-app-children').checked,
      });
      exeInput.value = '';
      exeInput.dataset.exePath = '';
      $('input-app-proxy-addr').value = '';
      $('input-app-test-url').value = '';
      resetRunningAppSelection();
      updateSelectedAppPreview('', '');
      await refreshStatus();
      toast(t('toast.app_added'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('apps-tbody').addEventListener('change', async (e) => {
    if (!e.target.classList.contains('app-toggle')) return;
    try {
      await api('PATCH', `/api/apps/${encodeURIComponent(e.target.dataset.id)}`, {
        enabled: e.target.checked,
      });
      await refreshStatus();
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('apps-tbody').addEventListener('click', async (e) => {
    const viewBtn = e.target.closest('.app-view-discovered');
    if (viewBtn) {
      state.discoveredModalAppId = viewBtn.dataset.id;
      state.discoveredSearch = '';
      $('discovered-search').value = '';
      $('app-test-result').classList.add('hidden');
      $('app-test-result').innerHTML = '';
      if (!$('app-test-url').value.trim()) {
        $('app-test-url').value = 'https://www.google.com/generate_204';
      }
      $('modal-app-discovered').classList.remove('hidden');
      renderDiscoveredModal();
      return;
    }
    const launchBtn = e.target.closest('.app-launch');
    if (launchBtn) {
      const wasRunning = launchBtn.dataset.running === '1';
      const prevHTML = launchBtn.innerHTML;
      launchBtn.disabled = true;
      launchBtn.classList.add('is-loading');
      launchBtn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${escapeHtml(t('apps.launching'))}</span>`;
      try {
        const res = await api('POST', `/api/apps/${encodeURIComponent(launchBtn.dataset.id)}/launch`);
        await refreshStatus();
        if (res.restarted || wasRunning) {
          toast(t('toast.app_restarted_proxy', { addr: res.proxyAddr }));
        } else {
          toast(t('toast.app_started_proxy', { addr: res.proxyAddr }));
        }
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        launchBtn.classList.remove('is-loading');
        launchBtn.innerHTML = prevHTML;
        launchBtn.disabled = false;
      }
      return;
    }
    const editBtn = e.target.closest('.app-edit');
    if (editBtn) {
      const app = (state.snapshot?.appRules || []).find((a) => a.id === editBtn.dataset.id);
      if (app) {
        $('edit-app-id').value = app.id;
        $('edit-app-name').value = app.name || app.exeName;
        $('edit-app-exe').value = app.exePath || app.exeName;
        $('edit-app-action').value = app.action;
        const parsed = splitProxyURL(app.proxyUrl);
        $('edit-app-proxy-type').value = parsed.scheme;
        $('edit-app-proxy-addr').value = parsed.addr;
        $('edit-app-config-mode').value = app.configMode || 'auto';
        $('edit-app-config-id').value = app.configId || '';
        $('edit-app-test-url').value = app.configTestUrl || '';
        $('edit-app-note').value = app.note || '';
        $('edit-app-children').checked = !!app.includeChildren;
        if (sharedCtx.syncEditAppFields) sharedCtx.syncEditAppFields();
        $('modal-edit-app').classList.remove('hidden');
      }
      return;
    }
    const actBtn = e.target.closest('.app-action');
    if (actBtn) {
      const next = nextAppActionInCycle(actBtn.dataset.action);
      try {
        await api('PATCH', `/api/apps/${encodeURIComponent(actBtn.dataset.id)}`, { action: next });
        await refreshStatus();
        toast(t('toast.app_route_changed', { action: actionLabel(next) }));
      } catch (err) {
        toast(err.message, 'err');
      }
      return;
    }
    const delBtn = e.target.closest('.app-del');
    if (delBtn) {
      try {
        await api('DELETE', `/api/apps/${encodeURIComponent(delBtn.dataset.id)}`);
        await refreshStatus();
        toast(t('toast.app_deleted'));
      } catch (err) {
        toast(err.message, 'err');
      }
    }
  });

  // Modal close handlers
  document.querySelectorAll('.modal-close').forEach((btn) => {
    btn.addEventListener('click', () => {
      $(btn.dataset.modal).classList.add('hidden');
    });
  });
  ['modal-edit-app', 'modal-edit-rule', 'modal-app-discovered', 'modal-confirm-reset', 'modal-session-routes', 'modal-edit-sub', 'modal-confirm-delete'].forEach((id) => {
    const el = $(id);
    if (!el) return;
    el.addEventListener('click', (e) => {
      if (e.target.id === id) el.classList.add('hidden');
    });
  });

  function renderSessionRoutesModal() {
    const routes = state.snapshot?.sessionRoutes || [];
    const tbody = $('session-routes-tbody');
    const empty = $('session-routes-empty');
    tbody.innerHTML = '';
    if (routes.length === 0) {
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');
    for (const r of routes) {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td class="mono" dir="ltr">${escapeHtml(r.destination || '')}</td>
        <td class="mono" dir="ltr">${escapeHtml(r.nextHop || '—')}</td>
        <td>${escapeHtml(r.interfaceName || `#${r.interfaceIndex || 0}`)}</td>
        <td class="mono">${escapeHtml(String(r.metric ?? ''))}</td>
      `;
      tbody.appendChild(tr);
    }
  }

  $('btn-show-session-routes').addEventListener('click', () => {
    $('modal-session-routes').classList.remove('hidden');
    refreshStatus();
  });

  $('discovered-search').addEventListener('input', (e) => {
    state.discoveredSearch = e.target.value;
    renderDiscoveredModal();
  });

  $('btn-app-test').addEventListener('click', runQuickAppTest);

  $('discovered-modal-content').addEventListener('click', (e) => {
    const testBtn = e.target.closest('.app-link-test');
    if (testBtn && state.discoveredModalAppId) {
      runAppLinkTest(state.discoveredModalAppId, testBtn.dataset.host);
      return;
    }
    const pill = e.target.closest('[data-copy]');
    if (pill) {
      copyText(pill.dataset.copy, pill.dataset.copy);
    }
  });

  // Save edited App Rule
  $('form-edit-app').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = $('edit-app-id').value;
    const action = $('edit-app-action').value;
    const proxyUrl = buildProxyURL($('edit-app-proxy-type').value, $('edit-app-proxy-addr').value);
    try {
      await api('PATCH', `/api/apps/${encodeURIComponent(id)}`, {
        name: $('edit-app-name').value.trim(),
        action,
        proxyUrl,
        configMode: $('edit-app-config-mode').value,
        configId: $('edit-app-config-id').value,
        configTestUrl: $('edit-app-test-url').value.trim(),
        note: $('edit-app-note').value.trim(),
        includeChildren: $('edit-app-children').checked,
      });
      $('modal-edit-app').classList.add('hidden');
      await refreshStatus();
      toast(t('toast.app_updated'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // Save edited IP/Domain Rule
  $('form-edit-rule').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = $('edit-rule-id').value;
    try {
      await api('PATCH', `/api/rules/${encodeURIComponent(id)}`, {
        action: $('edit-rule-action').value,
        customIp: $('edit-rule-customip').value.trim(),
        note: $('edit-rule-note').value.trim(),
      });
      $('modal-edit-rule').classList.add('hidden');
      await refreshStatus();
      toast(t('toast.rule_updated'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // TCP Bridge Form & Table
  $('form-add-bridge').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/bridges', {
        name: $('input-br-name').value.trim(),
        serviceType: $('select-br-type').value,
        listenAddr: $('input-br-listen').value.trim(),
        targetHost: $('input-br-host').value.trim(),
        targetPort: $('input-br-port').value.trim(),
        action: $('select-br-action').value,
      });
      $('input-br-name').value = '';
      $('select-br-type').value = 'auto';
      $('input-br-listen').value = '';
      $('input-br-host').value = '';
      $('input-br-port').value = '';
      await refreshStatus();
      toast(t('toast.bridge_added'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('bridges-tbody').addEventListener('mousedown', (e) => {
    if (e.target.classList.contains('bridge-type-select')) {
      state.bridgeDropdownOpen = true;
    }
  });

  $('bridges-tbody').addEventListener('keydown', (e) => {
    if (!e.target.classList.contains('bridge-type-select')) return;
    if (e.key === 'Escape') {
      state.bridgeDropdownOpen = false;
      e.target.blur();
    } else if (e.key === ' ' || e.key === 'Enter' || e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      state.bridgeDropdownOpen = true;
    }
  });

  $('bridges-tbody').addEventListener('focusout', (e) => {
    if (e.target.classList.contains('bridge-type-select')) {
      state.bridgeDropdownOpen = false;
      if (state.snapshot) {
        setTimeout(() => renderBridges(state.snapshot), 0);
      }
    }
  });

  $('bridges-tbody').addEventListener('change', async (e) => {
    if (e.target.classList.contains('bridge-type-select')) {
      state.bridgeDropdownOpen = false;
      state.bridgeRenderSig = '';
      const val = e.target.value;
      const id = e.target.dataset.id;
      e.target.blur();
      try {
        await api('PATCH', `/api/bridges/${encodeURIComponent(id)}`, {
          serviceType: val,
        });
        await refreshStatus();
      } catch (err) {
        toast(err.message, 'err');
      }
      return;
    }
    if (!e.target.classList.contains('bridge-toggle')) return;
    try {
      await api('PATCH', `/api/bridges/${encodeURIComponent(e.target.dataset.id)}`, {
        enabled: e.target.checked,
      });
      await refreshStatus();
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('bridges-tbody').addEventListener('click', async (e) => {
    const copyBtn = e.target.closest('.bridge-copy');
    if (copyBtn) {
      copyText(copyBtn.dataset.copy, copyBtn.dataset.copy);
      return;
    }
    const actBtn = e.target.closest('.bridge-action');
    if (actBtn) {
      const next = actBtn.dataset.action === 'direct' ? 'tunnel' : 'direct';
      try {
        await api('PATCH', `/api/bridges/${encodeURIComponent(actBtn.dataset.id)}`, { action: next });
        await refreshStatus();
        toast(t('toast.bridge_route_changed', { action: actionLabel(next) }));
      } catch (err) {
        toast(err.message, 'err');
      }
      return;
    }
    const testBtn = e.target.closest('.bridge-test');
    if (testBtn) {
      const id = testBtn.dataset.id;
      state.bridgeTests[id] = { loading: true };
      renderBridges(state.snapshot || { bridges: [] });
      try {
        const res = await api('POST', `/api/bridges/${encodeURIComponent(id)}/test`);
        state.bridgeTests[id] = { loading: false, ...res };
        await refreshStatus();
        if (res.reachable) {
          const outName = res.outboundName || actionLabel(res.action);
          toast(t('bridge.test_ok', {
            listen: res.listenAddr,
            target: `${res.targetHost}:${res.targetPort}`,
            ms: res.latencyMs,
            out: outName,
          }));
        } else {
          toast(t('bridge.test_fail', { err: res.error || t('common.failed') }), 'err');
        }
      } catch (err) {
        state.bridgeTests[id] = { loading: false, reachable: false, error: err.message };
        if (state.snapshot) renderBridges(state.snapshot);
        toast(err.message, 'err');
      }
      return;
    }
    const delBtn = e.target.closest('.bridge-del');
    if (delBtn) {
      try {
        await api('DELETE', `/api/bridges/${encodeURIComponent(delBtn.dataset.id)}`);
        await refreshStatus();
        toast(t('toast.bridge_deleted'));
      } catch (err) {
        toast(err.message, 'err');
      }
    }
  });

  // Real connection probe
  $('form-probe').addEventListener('submit', async (e) => {
    e.preventDefault();
    const query = $('input-probe-host').value.trim();
    const port = $('input-probe-port').value.trim() || '443';
    if (!query) return;

    const btn = $('btn-probe');
    btn.disabled = true;
    btn.textContent = t('common.testing');
    try {
      const res = await api('POST', '/api/probe', { query, port });
      const box = $('probe-result');
      box.classList.remove('hidden');

      const d = res.decision || {};
      const pillClass =
        d.action === 'direct' ? 'pill-ok' : d.action === 'tunnel' ? 'pill-tunnel' : 'pill-danger';
      const statusTxt = res.reachable
        ? `<span style="color:var(--accent-green)">${escapeHtml(t('probe.connected', { ms: res.latencyMs }))}</span>`
        : `<span style="color:var(--accent-red)">${escapeHtml(t('probe.failed', { err: res.error || t('common.error') }))}</span>`;

      box.innerHTML = `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
          <div>${statusTxt}</div>
          <span class="pill ${pillClass}" style="padding:2px 10px">${actionLabel(d.action)}</span>
        </div>
        <div class="test-kv">
          <span>Reason: ${escapeHtml(d.reason || '-')}</span>
          <span>Adapter: ${escapeHtml(d.outboundName || '-')}</span>
          ${res.actualLocalAddr ? `<span>LocalSocket: ${escapeHtml(res.actualLocalAddr)}</span>` : ''}
          ${d.resolvedIp ? `<span>ResolvedIP: ${escapeHtml(d.resolvedIp)}</span>` : ''}
        </div>
      `;
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = t('probe.btn');
    }
  });

  // Main workspace tabs
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.nav;
      document.querySelectorAll('.nav-tab').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.nav-panel').forEach((p) => p.classList.toggle('active', p.dataset.panel === target));
      if (target === 'monitor') {
        refreshSystemConns(false);
      } else if (target === 'apps') {
        refreshRunningApps(false);
        refreshActiveProxies(false);
      }
      window.VexelConfigs?.updateScrollNodesFab?.();
    });
  });

  // Add-rule tabs
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      for (const tab of ['single', 'bulk', 'country']) {
        $(`form-add-${tab}`).classList.toggle('hidden', btn.dataset.tab !== tab);
      }
    });
  });

  $('rule-country').addEventListener('click', () => {
    setCountryPickerOpen($('country-dropdown').classList.contains('hidden'));
  });
  $('rule-country-search').addEventListener('input', filterCountries);
  $('country-dropdown').addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    const search = $('rule-country-search');
    const first = $('country-list').querySelector('button');
    if (e.key === 'Escape') {
      e.preventDefault();
      setCountryPickerOpen(false);
      $('rule-country').focus();
    } else if (e.key === 'Enter' && e.target === search) {
      e.preventDefault();
      first?.click();
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (e.key === 'ArrowDown') (e.target === search ? first : e.target.nextElementSibling)?.focus();
      else (e.target.previousElementSibling || search).focus();
    }
  });
  $('country-list').addEventListener('click', (e) => {
    const code = e.target.closest('[data-code]')?.dataset.code;
    if (!code) return;
    $('rule-country').value = code;
    updateCountryTrigger();
    const rule = state.snapshot?.rules?.find(r => r.targetKind === 'country' && r.target === code);
    if (rule) $('rule-country-action').value = rule.action;
    setCountryPickerOpen(false);
    $('rule-country').focus();
  });
  for (const event of ['click', 'focusin']) {
    document.addEventListener(event, (e) => {
      if (!$('country-dropdown').classList.contains('hidden') && !e.target.closest('#country-picker')) {
        setCountryPickerOpen(false);
      }
    });
  }

  $('form-add-country').addEventListener('submit', async (e) => {
    e.preventDefault();
    const select = $('rule-country');
    const route = $('rule-country-action');
    const button = $('rule-country-apply');
    if (button.disabled) return;
    if (!select.value) return setCountryPickerOpen(true);
    select.disabled = route.disabled = button.disabled = true;
    button.dataset.i18n = 'rules.country_busy';
    button.textContent = t(button.dataset.i18n);
    try {
      const rule = await api('POST', '/api/rules/country', { code: select.value, action: route.value });
      await refreshStatus();
      toast(t('rules.country_done', {
        country: countryNames.get(rule.target), action: actionLabel(rule.action), count: rule.countryCount,
      }));
    } catch (err) {
      await refreshStatus();
      toast(t('rules.country_error', { error: err.message }), 'err');
    } finally {
      select.disabled = route.disabled = button.disabled = false;
      button.dataset.i18n = 'rules.country_apply';
      button.textContent = t(button.dataset.i18n);
    }
  });

  // Add Single Rule
  $('form-add-single').addEventListener('submit', async (e) => {
    e.preventDefault();
    const target = $('input-target').value.trim();
    if (!target) return;
    try {
      await api('POST', '/api/rules', {
        target,
        customIp: $('input-custom-ip').value.trim(),
        action: $('select-action').value,
        note: $('input-note').value.trim(),
      });
      $('input-target').value = '';
      $('input-custom-ip').value = '';
      $('input-note').value = '';
      await refreshStatus();
      toast(t('toast.rule_added_target', { target }));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // Add Bulk Rules
  $('form-add-bulk').addEventListener('submit', async (e) => {
    e.preventDefault();
    const lines = $('textarea-bulk').value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (!lines.length) return;
    try {
      const res = await api('POST', '/api/rules/bulk', {
        targets: lines,
        action: $('select-bulk-action').value,
        note: $('input-bulk-note').value.trim(),
      });
      $('textarea-bulk').value = '';
      await refreshStatus();
      const added = res.added?.length || 0;
      const skipped = res.skipped?.length || 0;
      toast(t('toast.bulk_added', { added, skipped: skipped ? ` (${skipped})` : '' }), skipped ? 'warn' : 'ok');
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // Rules Table actions
  $('rules-tbody').addEventListener('change', async (e) => {
    if (!e.target.classList.contains('rule-toggle')) return;
    try {
      await api('PATCH', `/api/rules/${encodeURIComponent(e.target.dataset.id)}`, {
        enabled: e.target.checked,
      });
      await refreshStatus();
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('rules-tbody').addEventListener('click', async (e) => {
    const editBtn = e.target.closest('.rule-edit');
    if (editBtn) {
      const rule = (state.snapshot?.rules || []).find((r) => r.id === editBtn.dataset.id);
      if (rule) {
        $('edit-rule-id').value = rule.id;
        const country = rule.targetKind === 'country';
        $('edit-rule-target').value = country ? `${countryNames.get(rule.target) || ''} (${rule.target})` : rule.target;
        const block = $('edit-rule-action').querySelector('[value="block"]');
        block.hidden = block.disabled = country;
        $('edit-rule-action').value = rule.action;
        $('edit-rule-customip').value = rule.customIp || '';
        $('edit-rule-customip-wrap').classList.toggle('hidden', rule.targetKind !== 'domain');
        $('edit-rule-note').value = rule.note || '';
        $('modal-edit-rule').classList.remove('hidden');
      }
      return;
    }
    const actBtn = e.target.closest('.rule-action');
    if (actBtn) {
      const next = actBtn.dataset.kind === 'country' && actBtn.dataset.action === 'tunnel'
        ? 'direct' : nextActionInCycle(actBtn.dataset.action);
      try {
        await api('PATCH', `/api/rules/${encodeURIComponent(actBtn.dataset.id)}`, { action: next });
        await refreshStatus();
        toast(t('toast.rule_route_changed', { action: actionLabel(next) }));
      } catch (err) {
        toast(err.message, 'err');
      }
      return;
    }

    const delBtn = e.target.closest('.rule-del');
    if (delBtn) {
      try {
        await api('DELETE', `/api/rules/${encodeURIComponent(delBtn.dataset.id)}`);
        await refreshStatus();
        toast(t('toast.rule_deleted'));
      } catch (err) {
        toast(err.message, 'err');
      }
    }
  });

  // Quick rule from live traffic log
  $('logs-tbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('.quick-rule');
    if (!btn) return;
    try {
      await api('POST', '/api/rules', {
        target: btn.dataset.host,
        action: btn.dataset.action,
        note: t('note.from_live_monitor'),
      });
      await refreshStatus();
      toast(t('toast.quick_rule_added', { action: actionLabel(btn.dataset.action), host: btn.dataset.host }));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // System Connection Explorer handlers
  $('btn-refresh-sysconns').addEventListener('click', () => refreshSystemConns(true));
  $('input-sysconn-search').addEventListener('input', (e) => {
    state.sysConnSearch = e.target.value;
    renderSystemConns();
  });

  $('sysconns-tbody').addEventListener('click', async (e) => {
    const ipBtn = e.target.closest('.sysconn-ip-rule');
    if (ipBtn) {
      try {
        await api('POST', '/api/rules', {
          target: ipBtn.dataset.ip,
          action: ipBtn.dataset.action,
          note: t('note.from_sysconns'),
        });
        await refreshStatus();
        toast(t('toast.rule_added_target', { target: ipBtn.dataset.ip }));
      } catch (err) {
        toast(err.message, 'err');
      }
      return;
    }

    const appBtn = e.target.closest('.sysconn-app-rule');
    if (appBtn) {
      try {
        await api('POST', '/api/apps', {
          exeName: appBtn.dataset.exe,
          exePath: appBtn.dataset.path,
          action: 'direct',
          includeChildren: true,
        });
        await refreshStatus();
        toast(t('toast.app_added_name', { exe: appBtn.dataset.exe }));
      } catch (err) {
        toast(err.message, 'err');
      }
    }
  });

  // Search & filters
  $('input-search').addEventListener('input', (e) => {
    state.search = e.target.value;
    renderRules(state.snapshot || {});
  });

  document.querySelectorAll('.chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      document.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
      chip.classList.add('active');
      state.filter = chip.dataset.filter;
      renderRules(state.snapshot || {});
    });
  });

  // Clear logs
  $('btn-clear-logs').addEventListener('click', async () => {
    try {
      await api('POST', '/api/logs/clear');
      await refreshStatus();
      toast(t('toast.logs_cleared'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // Export / Import JSON
  $('btn-export').addEventListener('click', async () => {
    try {
      const cfg = await api('GET', '/api/config/export');
      const blob = new Blob([JSON.stringify(cfg, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'vexel-config.json';
      a.click();
      URL.revokeObjectURL(url);
      toast(t('toast.exported'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('btn-import').addEventListener('click', () => $('file-import').click());
  $('file-import').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      const snap = await api('POST', '/api/config/import', parsed);
      state.settingsDirty = false;
      state.snapshot = snap;
      renderAll();
      toast(t('toast.imported'));
    } catch (err) {
      toast(t('toast.import_err', { msg: err.message }), 'err');
    } finally {
      e.target.value = '';
    }
  });

  $('btn-reset-config').addEventListener('click', () => {
    $('modal-confirm-reset').classList.remove('hidden');
  });

  $('btn-confirm-reset-config').addEventListener('click', async () => {
    const btn = $('btn-confirm-reset-config');
    btn.disabled = true;
    try {
      const snap = await api('POST', '/api/config/reset');
      state.settingsDirty = false;
      state.appLinkTests = {};
      state.discoveredModalAppId = '';
      state.snapshot = snap;
      $('modal-confirm-reset').classList.add('hidden');
      renderAll();
      toast(t('toast.reset_done'));
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  });

  function renderUpdateSettingsCard() {
    const snap = state.snapshot || {};
    const curVer = `v${state.updateInfo?.currentVersion || snap.appVersion || '1.0.0'}`;
    if ($('app-version-badge')) {
      $('app-version-badge').textContent = curVer;
    }

    const info = state.updateInfo;
    const latestEl = $('update-latest-badge');
    const latestBox = $('update-latest-box');
    const pillEl = $('update-settings-pill');
    const openBtn = $('btn-settings-open-update');
    const statusEl = $('update-settings-status');

    if (info) {
      const latestVer = info.tagName || (info.latestVersion ? `v${info.latestVersion}` : curVer);
      if (latestEl) latestEl.textContent = latestVer;
      if (info.updateAvailable) {
        if (latestBox) latestBox.classList.add('has-update');
        if (pillEl) {
          pillEl.className = 'pill pill-ok';
          pillEl.textContent = t('update.status_available');
        }
        if (openBtn) openBtn.classList.remove('hidden');
        if (statusEl) {
          if (snap.updateSnoozeUntilUnix && snap.updateSnoozeUntilUnix > Math.floor(Date.now() / 1000)) {
            const loc = window.VexelI18n?.getLang() === 'fa' ? 'fa-IR' : 'en-US';
            const dt = new Intl.DateTimeFormat(loc, { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(snap.updateSnoozeUntilUnix * 1000));
            statusEl.textContent = `${t('update.header_pill', { tag: latestVer })} (${dt})`;
          } else {
            statusEl.textContent = t('update.header_pill', { tag: latestVer });
          }
        }
      } else {
        if (latestBox) latestBox.classList.remove('has-update');
        if (pillEl) {
          pillEl.className = 'pill pill-ok';
          pillEl.textContent = t('update.status_uptodate');
        }
        if (openBtn) openBtn.classList.add('hidden');
        if (statusEl) statusEl.textContent = t('update.up_to_date', { ver: curVer });
      }
    } else {
      if (latestEl) latestEl.textContent = '—';
      if (latestBox) latestBox.classList.remove('has-update');
      if (pillEl) {
        pillEl.className = 'pill pill-muted';
        pillEl.textContent = t('update.status_idle');
      }
      if (openBtn) openBtn.classList.add('hidden');
      if (statusEl) statusEl.textContent = t('update.card_desc');
    }
  }

  function updateHeaderUpdateBadge() {
    const btn = $('btn-header-update');
    if (btn) {
      const info = state.updateInfo;
      if (info && info.updateAvailable) {
        btn.textContent = t('update.header_pill', { tag: info.tagName || `v${info.latestVersion}` });
        btn.classList.remove('hidden');
      } else {
        btn.classList.add('hidden');
      }
    }
    renderUpdateSettingsCard();
  }

  function openUpdateModal(info) {
    if (!info) return;
    $('update-cur-ver').textContent = `v${info.currentVersion || '1.0.0'}`;
    $('update-new-ver').textContent = info.tagName || `v${info.latestVersion || ''}`;
    $('update-release-title').textContent = info.releaseName || info.tagName || '';
    $('update-release-notes').textContent = (info.releaseNotes || '').trim() || t('update.no_notes');

    const link = $('link-update-release');
    if (link) {
      if (info.releaseUrl) {
        link.href = info.releaseUrl;
        link.classList.remove('hidden');
      } else {
        link.classList.add('hidden');
      }
    }

    const canAutoInstall = !!info.downloadUrl;
    const btnInstall = $('btn-update-install');
    btnInstall.disabled = !canAutoInstall;
    btnInstall.title = canAutoInstall ? '' : t('update.no_binary');
    $('btn-update-snooze').disabled = false;
    $('btn-update-close-x').disabled = false;
    $('update-progress-wrap').classList.add('hidden');
    $('update-progress-fill').style.width = '0%';
    $('update-progress-pct').textContent = '0%';
    if (!canAutoInstall) {
      $('update-error-box').textContent = t('update.no_binary');
      $('update-error-box').classList.remove('hidden');
    } else {
      $('update-error-box').classList.add('hidden');
      $('update-error-box').textContent = '';
    }
    $('modal-app-update').classList.remove('hidden');
  }

  async function checkUpdates(force = false) {
    try {
      const info = await api('GET', `/api/update/check${force ? '?force=1' : ''}`);
      state.updateInfo = info;
      updateHeaderUpdateBadge();
      if (info.updateAvailable && (force || info.shouldPrompt)) {
        openUpdateModal(info);
      } else if (force) {
        toast(t('update.up_to_date', { ver: `v${info.currentVersion || '1.0.0'}` }));
      }
    } catch (err) {
      if (force) {
        toast(err.message, 'err');
      }
    }
  }

  async function snoozeUpdate() {
    $('modal-app-update').classList.add('hidden');
    try {
      const res = await api('POST', '/api/update/snooze', { days: 3 });
      if (state.snapshot && res?.snoozedUntil) {
        state.snapshot.updateSnoozeUntilUnix = res.snoozedUntil;
      }
      renderUpdateSettingsCard();
      toast(t('update.snoozed_toast'));
    } catch {
      // Non-fatal
    }
  }

  $('btn-header-update')?.addEventListener('click', () => {
    if (state.updateInfo) openUpdateModal(state.updateInfo);
  });
  $('btn-settings-open-update')?.addEventListener('click', () => {
    if (state.updateInfo) openUpdateModal(state.updateInfo);
  });

  $('btn-check-updates')?.addEventListener('click', async () => {
    const btn = $('btn-check-updates');
    const prev = btn.textContent;
    btn.disabled = true;
    btn.classList.add('is-loading');
    btn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${escapeHtml(t('update.checking'))}</span>`;
    try {
      await checkUpdates(true);
    } finally {
      btn.classList.remove('is-loading');
      btn.textContent = prev;
      btn.disabled = false;
    }
  });

  $('chk-auto-update-check')?.addEventListener('change', async (e) => {
    const enabled = e.target.checked;
    try {
      const snap = await api('PUT', '/api/settings', buildSettingsPayload({ autoUpdateCheckEnabled: enabled }));
      state.snapshot = snap;
      toast(t(enabled ? 'update.auto_on' : 'update.auto_off'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  // Live Traffic Sparkline (rolling 40 samples)
  const trafficHistory = { down: new Array(40).fill(0), up: new Array(40).fill(0) };
  function pushTrafficSample(downBps, upBps) {
    trafficHistory.down.push(Math.max(0, Number(downBps) || 0));
    trafficHistory.up.push(Math.max(0, Number(upBps) || 0));
    if (trafficHistory.down.length > 40) trafficHistory.down.shift();
    if (trafficHistory.up.length > 40) trafficHistory.up.shift();
    drawTrafficSparkline();
  }
  function drawTrafficSparkline() {
    const canvas = $('traffic-sparkline');
    if (!canvas) return;
    const ctx2d = canvas.getContext('2d');
    if (!ctx2d) return;
    const w = canvas.width;
    const h = canvas.height;
    ctx2d.clearRect(0, 0, w, h);

    const isLight = getCurrentTheme() === 'light';
    const maxVal = Math.max(1024, ...trafficHistory.down, ...trafficHistory.up);
    ctx2d.strokeStyle = isLight ? 'rgba(100, 116, 139, 0.2)' : 'rgba(148, 163, 184, 0.14)';
    ctx2d.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const y = (h / 4) * i;
      ctx2d.beginPath();
      ctx2d.moveTo(0, y);
      ctx2d.lineTo(w, y);
      ctx2d.stroke();
    }

    const drawSeries = (arr, stroke, fill) => {
      const step = w / (arr.length - 1);
      ctx2d.beginPath();
      arr.forEach((v, idx) => {
        const x = idx * step;
        const y = h - 6 - ((v / maxVal) * (h - 14));
        if (idx === 0) ctx2d.moveTo(x, y);
        else ctx2d.lineTo(x, y);
      });
      ctx2d.strokeStyle = stroke;
      ctx2d.lineWidth = 2;
      ctx2d.stroke();
      ctx2d.lineTo(w, h);
      ctx2d.lineTo(0, h);
      ctx2d.closePath();
      ctx2d.fillStyle = fill;
      ctx2d.fill();
    };
    drawSeries(
      trafficHistory.down,
      isLight ? '#0284c7' : '#38bdf8',
      isLight ? 'rgba(2, 132, 199, 0.16)' : 'rgba(56, 189, 248, 0.14)',
    );
    drawSeries(
      trafficHistory.up,
      isLight ? '#059669' : '#34d399',
      isLight ? 'rgba(5, 150, 105, 0.14)' : 'rgba(52, 211, 153, 0.12)',
    );
  }

  // One-click Rule Presets (Iran Direct / AdBlock)
  const bindRulePreset = (btnId, preset) => {
    $(btnId)?.addEventListener('click', async () => {
      const btn = $(btnId);
      btn.disabled = true;
      try {
        const res = await api('POST', '/api/rules/preset', { preset });
        await refreshStatus();
        toast(t('toast.preset_applied', { count: res.added || 0 }));
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });
  };
  bindRulePreset('btn-preset-iran', 'iran_direct');
  bindRulePreset('btn-preset-adblock', 'adblock');

  // Diagnostics & Crash Logs Viewer
  let activeDiagTab = 'app';
  let cachedDiagLogs = { appLogPath: '', appLog: '', serviceLogPath: '', serviceLog: '' };

  function renderDiagViewer() {
    const pathEl = $('diag-log-path');
    const preEl = $('diag-log-viewer');
    if (!preEl) return;
    const isSvc = activeDiagTab === 'service';
    if (pathEl) pathEl.textContent = isSvc ? (cachedDiagLogs.serviceLogPath || '') : (cachedDiagLogs.appLogPath || '');
    const text = isSvc ? (cachedDiagLogs.serviceLog || '') : (cachedDiagLogs.appLog || '');
    preEl.textContent = text.trim() ? text : t('diag.empty');
    preEl.scrollTop = preEl.scrollHeight;
  }

  async function refreshDiagLogs(showToast = false) {
    try {
      cachedDiagLogs = await api('GET', '/api/diagnostics/logs');
      renderDiagViewer();
      if (showToast) toast(t('diag.refresh'));
    } catch (err) {
      if (showToast) toast(err.message, 'err');
    }
  }

  document.querySelectorAll('[data-diag-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeDiagTab = btn.dataset.diagTab || 'app';
      document.querySelectorAll('[data-diag-tab]').forEach((b) => b.classList.toggle('active', b === btn));
      renderDiagViewer();
    });
  });

  $('btn-diag-refresh')?.addEventListener('click', () => void refreshDiagLogs(true));
  $('btn-diag-copy')?.addEventListener('click', async () => {
    const text = activeDiagTab === 'service' ? cachedDiagLogs.serviceLog : cachedDiagLogs.appLog;
    try {
      await navigator.clipboard.writeText(text || '');
      toast(t('toast.diag_copied'));
    } catch {
      toast(t('toast.copy_fail'), 'err');
    }
  });
  $('btn-diag-download')?.addEventListener('click', async () => {
    try {
      const resp = await fetch('/api/diagnostics/download', { headers: { 'X-Session-Token': SESSION_TOKEN } });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'vexel-diagnostics.txt';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast(err.message, 'err');
    }
  });
  $('btn-diag-clear')?.addEventListener('click', async () => {
    try {
      await api('POST', '/api/diagnostics/clear');
      await refreshDiagLogs(false);
      toast(t('toast.diag_cleared'));
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  $('btn-update-snooze')?.addEventListener('click', snoozeUpdate);
  $('btn-update-close-x')?.addEventListener('click', snoozeUpdate);

  $('btn-update-install')?.addEventListener('click', async () => {
    const btnInstall = $('btn-update-install');
    const btnSnooze = $('btn-update-snooze');
    const btnCloseX = $('btn-update-close-x');
    btnInstall.disabled = true;
    btnSnooze.disabled = true;
    btnCloseX.disabled = true;
    $('update-error-box').classList.add('hidden');
    $('update-progress-wrap').classList.remove('hidden');
    $('update-progress-label').textContent = t('update.downloading');

    try {
      await api('POST', '/api/update/apply');
      if (state.updatePollTimer) clearInterval(state.updatePollTimer);
      state.updatePollTimer = setInterval(async () => {
        try {
          const st = await api('GET', '/api/update/status');
          const a = st.apply || {};
          const pct = Math.max(0, Math.min(100, a.progressPercent || 0));
          $('update-progress-fill').style.width = `${pct}%`;
          $('update-progress-pct').textContent = `${pct}%`;
          if (a.state === 'downloading') {
            const dlTxt = a.totalBytes > 0 ? ` (${formatBytes(a.downloadedBytes)} / ${formatBytes(a.totalBytes)})` : '';
            $('update-progress-label').textContent = `${t('update.downloading')}${dlTxt}`;
          } else if (a.state === 'applying') {
            $('update-progress-label').textContent = t('update.applying');
          } else if (a.state === 'restarting') {
            $('update-progress-label').textContent = t('update.restarting');
            clearInterval(state.updatePollTimer);
            state.updatePollTimer = null;
          } else if (a.state === 'error') {
            clearInterval(state.updatePollTimer);
            state.updatePollTimer = null;
            $('update-error-box').textContent = a.error || t('common.error');
            $('update-error-box').classList.remove('hidden');
            btnInstall.disabled = false;
            btnSnooze.disabled = false;
            btnCloseX.disabled = false;
          }
        } catch {
          // Process exited for replacement/restart
          clearInterval(state.updatePollTimer);
          state.updatePollTimer = null;
        }
      }, 250);
    } catch (err) {
      $('update-error-box').textContent = err.message;
      $('update-error-box').classList.remove('hidden');
      $('update-progress-wrap').classList.add('hidden');
      btnInstall.disabled = false;
      btnSnooze.disabled = false;
      btnCloseX.disabled = false;
    }
  });

  async function boot() {
    try {
      // Only wait for primary status before showing the main window so startup is instant
      // even when another VPN/proxy is active; secondary tabs populate right behind it.
      await refreshStatus();
    } finally {
      api('POST', '/api/ui/ready').catch(() => {});
    }
    void Promise.allSettled([
      refreshRunningApps(false),
      refreshActiveProxies(false),
      refreshSystemConns(false),
      refreshDiagLogs(false),
    ]);
    void window.VexelConfigs?.runStartupSync?.();
    setTimeout(() => { void checkUpdates(false); }, 1200);
    setInterval(() => {
      refreshStatus();
      if ($('chk-sysconn-auto')?.checked) {
        refreshSystemConns(false);
      }
    }, 2500);
  }

  const sharedCtx = { $, t, api, apiStream, toast, escapeHtml, refreshStatus, state };
  window.VexelI18n?.setLang('en');
  applyTheme(getCurrentTheme());
  window.VexelConfigs?.init(sharedCtx);

  boot();
})();
