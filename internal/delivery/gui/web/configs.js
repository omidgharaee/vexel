window.VexelConfigs = (() => {
  let ctx = null;
  let configSearch = '';
  let configCountryFilter = '';
  let configFavoritesOnly = false;
  let lastCountryOptionsSig = '';
  let coreSettingsDirty = false;
  let coreSyncSeq = 0;
  let blockedCountriesDirty = false;
  let testingIds = new Set();
  let testingAll = false;
  let streamedHealth = new Map();
  let coreTogglePending = null; // 'connecting' | 'disconnecting' | null
  let coreConnectedAtUnix = 0;
  let coreUptimeTimer = null;
  let configSort = { key: '', dir: 'asc' };
  let collapsedGroups = new Set();
  let pickers = {};
  let geoPicker = null;
  let pendingDeleteAction = null;
  let startupSyncDone = false;
  let lastSubsRenderSig = '';
  let lastConfigsRenderSig = '';
  let groupShowLimits = new Map();
  const DEFAULT_GROUP_LIMIT = 150;
  const PICKER_RENDER_CAP = 120;

  function renderSafeSVG(container, svgText) {
    if (!container) return;
    container.textContent = '';
    if (!svgText) return;
    try {
      const doc = new DOMParser().parseFromString(String(svgText), 'image/svg+xml');
      const root = doc.documentElement;
      if (root && root.tagName.toLowerCase() === 'svg' && !doc.querySelector('parsererror')) {
        // Strip any unexpected script/foreignObject elements defensively.
        root.querySelectorAll('script, foreignObject').forEach((n) => n.remove());
        container.appendChild(document.importNode(root, true));
      }
    } catch {
      // Invalid SVG payload ignored safely
    }
  }

  const PRESET_COUNTRIES = [
    ['IR', 'Iran'],
    ['RU', 'Russia'],
    ['CN', 'China'],
    ['BY', 'Belarus'],
    ['KP', 'North Korea'],
    ['CU', 'Cuba'],
    ['SY', 'Syria'],
    ['TM', 'Turkmenistan'],
    ['AE', 'United Arab Emirates'],
    ['TR', 'Turkey'],
    ['SA', 'Saudi Arabia'],
    ['EG', 'Egypt'],
    ['IQ', 'Iraq'],
    ['AF', 'Afghanistan'],
    ['PK', 'Pakistan'],
    ['DE', 'Germany'],
    ['US', 'United States'],
    ['GB', 'United Kingdom'],
    ['FR', 'France'],
    ['NL', 'Netherlands'],
    ['FI', 'Finland'],
    ['SE', 'Sweden'],
    ['PL', 'Poland'],
    ['CH', 'Switzerland'],
    ['AT', 'Austria'],
    ['ES', 'Spain'],
    ['IT', 'Italy'],
    ['CA', 'Canada'],
    ['JP', 'Japan'],
    ['SG', 'Singapore'],
    ['HK', 'Hong Kong'],
    ['KR', 'South Korea'],
    ['IN', 'India'],
    ['UA', 'Ukraine'],
    ['AZ', 'Azerbaijan'],
    ['AM', 'Armenia'],
    ['GE', 'Georgia'],
    ['AU', 'Australia'],
    ['BR', 'Brazil'],
  ];

  const COUNTRY_NAME_MAP = Object.fromEntries(PRESET_COUNTRIES);
  const t = (key, vars) => (window.VexelI18n ? window.VexelI18n.t(key, vars) : key);
  const EXTRA_COUNTRY_NAMES = {
    RO: 'Romania', BG: 'Bulgaria', CZ: 'Czechia', HU: 'Hungary', NO: 'Norway',
    DK: 'Denmark', BE: 'Belgium', IE: 'Ireland', PT: 'Portugal', GR: 'Greece',
    IL: 'Israel', TW: 'Taiwan', KZ: 'Kazakhstan', UZ: 'Uzbekistan', MD: 'Moldova',
    EE: 'Estonia', LT: 'Lithuania', LV: 'Latvia', LU: 'Luxembourg', IS: 'Iceland',
  };
  const H_STRIPES = {
    DE: ['#000000', '#dd0000', '#ffce00'],
    NL: ['#ae1c28', '#ffffff', '#21468b'],
    RU: ['#ffffff', '#0039a6', '#d52b1e'],
    AT: ['#ed2939', '#ffffff', '#ed2939'],
    HU: ['#cd2a3e', '#ffffff', '#436f4d'],
    BG: ['#ffffff', '#00966e', '#d62612'],
    AM: ['#d90012', '#0033a0', '#f2a800'],
    EE: ['#0072ce', '#000000', '#ffffff'],
    LT: ['#fdb913', '#006a44', '#c1272d'],
    LU: ['#ed2939', '#ffffff', '#00a1de'],
    IR: ['#239f40', '#ffffff', '#da0000'],
    EG: ['#ce1126', '#ffffff', '#000000'],
    IQ: ['#ce1126', '#ffffff', '#000000'],
    SY: ['#ce1126', '#ffffff', '#000000'],
    AZ: ['#00b5e2', '#ef3340', '#509e2f'],
    UA: ['#0057b7', '#ffd700'],
    PL: ['#ffffff', '#dc143c'],
  };
  const V_STRIPES = {
    FR: ['#0055a4', '#ffffff', '#ef4135'],
    IT: ['#009246', '#ffffff', '#ce2b37'],
    BE: ['#000000', '#fae042', '#ed2939'],
    IE: ['#169b62', '#ffffff', '#ff883e'],
    RO: ['#002b7f', '#fcd116', '#ce1126'],
    MD: ['#0046ae', '#ffd200', '#cc092f'],
  };
  const NORDIC_FLAGS = {
    FI: ['#ffffff', '#003580', ''],
    SE: ['#006aa7', '#fecc02', ''],
    DK: ['#c60c30', '#ffffff', ''],
    NO: ['#ba0c2f', '#ffffff', '#00205b'],
    IS: ['#02529c', '#ffffff', '#dc1e35'],
  };

  function countryNameByCode(code) {
    const c = String(code || '').trim().toUpperCase();
    return COUNTRY_NAME_MAP[c] || EXTRA_COUNTRY_NAMES[c] || c;
  }

  function renderCountryFlagSVG(countryCode) {
    const cc = String(countryCode || '').trim().toUpperCase();
    if (!cc || !ctx) return '';
    const { escapeHtml } = ctx;
    const tip = `${cc} — ${countryNameByCode(cc)}`;
    let inner = '';
    if (H_STRIPES[cc]) {
      const cols = H_STRIPES[cc];
      const h = 18 / cols.length;
      inner = cols.map((col, i) => `<rect y="${i * h}" width="24" height="${h + 0.2}" fill="${col}"/>`).join('');
      if (cc === 'IR') inner += '<circle cx="12" cy="9" r="1.6" fill="#da0000"/>';
      if (cc === 'AZ') inner += '<circle cx="12" cy="9" r="1.7" fill="#fff"/>';
    } else if (V_STRIPES[cc]) {
      const cols = V_STRIPES[cc];
      const w = 24 / cols.length;
      inner = cols.map((col, i) => `<rect x="${i * w}" width="${w + 0.2}" height="18" fill="${col}"/>`).join('');
    } else if (NORDIC_FLAGS[cc]) {
      const [bg, c1, c2] = NORDIC_FLAGS[cc];
      inner = `<rect width="24" height="18" fill="${bg}"/><rect x="6" width="4" height="18" fill="${c1}"/><rect y="7" width="24" height="4" fill="${c1}"/>`;
      if (c2) inner += `<rect x="7" width="2" height="18" fill="${c2}"/><rect y="8" width="24" height="2" fill="${c2}"/>`;
    } else if (cc === 'US') {
      inner = '<rect width="24" height="18" fill="#b22234"/><rect y="2.6" width="24" height="2.4" fill="#fff"/><rect y="7.6" width="24" height="2.4" fill="#fff"/><rect y="12.6" width="24" height="2.4" fill="#fff"/><rect width="11" height="10" fill="#3c3b6e"/>';
    } else if (cc === 'GB') {
      inner = '<rect width="24" height="18" fill="#012169"/><path d="M0 0L24 18M24 0L0 18" stroke="#fff" stroke-width="3.2"/><path d="M0 0L24 18M24 0L0 18" stroke="#c8102e" stroke-width="1.6"/><rect x="10" width="4" height="18" fill="#fff"/><rect y="7" width="24" height="4" fill="#fff"/><rect x="10.7" width="2.6" height="18" fill="#c8102e"/><rect y="7.7" width="24" height="2.6" fill="#c8102e"/>';
    } else if (cc === 'CH') {
      inner = '<rect width="24" height="18" fill="#da291c"/><rect x="10" y="3.5" width="4" height="11" fill="#fff"/><rect x="6.5" y="7" width="11" height="4" fill="#fff"/>';
    } else if (cc === 'JP') {
      inner = '<rect width="24" height="18" fill="#ffffff"/><circle cx="12" cy="9" r="4.6" fill="#bc002d"/>';
    } else if (cc === 'KR') {
      inner = '<rect width="24" height="18" fill="#ffffff"/><circle cx="12" cy="9" r="4.4" fill="#cd2e3a"/><path d="M7.6 9a4.4 4.4 0 0 0 8.8 0z" fill="#0047a0"/>';
    } else if (cc === 'CA') {
      inner = '<rect width="24" height="18" fill="#ff0000"/><rect x="6" width="12" height="18" fill="#ffffff"/><path d="M12 4.2l1.2 3.1 2.5-.6-1.2 2.4 1.6 1.1-2.8.4.4 2.8h-3.4l.4-2.8-2.8-.4 1.6-1.1-1.2-2.4 2.5.6z" fill="#ff0000"/>';
    } else if (cc === 'TR') {
      inner = '<rect width="24" height="18" fill="#e30a17"/><circle cx="10.3" cy="9" r="4.2" fill="#fff"/><circle cx="11.5" cy="9" r="3.4" fill="#e30a17"/><polygon points="15.8,9 14.3,9.7 14.7,8.1 13.6,7.1 15.2,7.1 15.8,5.7 16.4,7.1 18,7.1 16.9,8.1 17.3,9.7" fill="#fff"/>';
    } else if (cc === 'AE') {
      inner = '<rect width="24" height="6" fill="#00732f"/><rect y="6" width="24" height="6" fill="#ffffff"/><rect y="12" width="24" height="6" fill="#000000"/><rect width="6.5" height="18" fill="#ff0000"/>';
    } else if (cc === 'SA') {
      inner = '<rect width="24" height="18" fill="#006c35"/><rect x="5" y="7.5" width="14" height="2" rx="1" fill="#ffffff"/>';
    } else if (cc === 'CN') {
      inner = '<rect width="24" height="18" fill="#de2910"/><circle cx="6.2" cy="5.5" r="2.2" fill="#ffde00"/>';
    } else if (cc === 'SG') {
      inner = '<rect width="24" height="9" fill="#ef3340"/><rect y="9" width="24" height="9" fill="#ffffff"/><circle cx="6.2" cy="4.6" r="2.6" fill="#fff"/><circle cx="7.2" cy="4.6" r="2.2" fill="#ef3340"/>';
    } else if (cc === 'HK') {
      inner = '<rect width="24" height="18" fill="#de2910"/><circle cx="12" cy="9" r="3.6" fill="#ffffff"/>';
    } else if (cc === 'IN') {
      inner = '<rect width="24" height="6" fill="#ff9933"/><rect y="6" width="24" height="6" fill="#ffffff"/><rect y="12" width="24" height="6" fill="#138808"/><circle cx="12" cy="9" r="2.1" fill="none" stroke="#000080" stroke-width="1"/>';
    } else if (cc === 'AU') {
      inner = '<rect width="24" height="18" fill="#012169"/><rect width="10" height="8" fill="#c8102e"/><circle cx="17" cy="12" r="1.4" fill="#fff"/><circle cx="19" cy="6" r="1" fill="#fff"/>';
    } else if (cc === 'BR') {
      inner = '<rect width="24" height="18" fill="#009c3b"/><polygon points="12,2.5 21,9 12,15.5 3,9" fill="#ffdf00"/><circle cx="12" cy="9" r="3.2" fill="#002776"/>';
    } else if (cc === 'ES') {
      inner = '<rect width="24" height="18" fill="#aa151b"/><rect y="4.5" width="24" height="9" fill="#f1bf00"/>';
    } else if (cc === 'PT') {
      inner = '<rect width="9.5" height="18" fill="#006600"/><rect x="9.5" width="14.5" height="18" fill="#ff0000"/><circle cx="9.5" cy="9" r="2.7" fill="#ffcc00"/>';
    } else if (cc === 'CZ') {
      inner = '<rect width="24" height="9" fill="#ffffff"/><rect y="9" width="24" height="9" fill="#d7141a"/><polygon points="0,0 11,9 0,18" fill="#11457e"/>';
    } else if (cc === 'GR') {
      inner = '<rect width="24" height="18" fill="#0d5eaf"/><rect y="3.6" width="24" height="2" fill="#fff"/><rect y="7.8" width="24" height="2" fill="#fff"/><rect y="12" width="24" height="2" fill="#fff"/><rect width="10" height="10" fill="#0d5eaf"/><rect x="4" width="2" height="10" fill="#fff"/><rect y="4" width="10" height="2" fill="#fff"/>';
    } else if (cc === 'IL') {
      inner = '<rect width="24" height="18" fill="#ffffff"/><rect y="2" width="24" height="2.4" fill="#0038b8"/><rect y="13.6" width="24" height="2.4" fill="#0038b8"/><circle cx="12" cy="9" r="2.2" fill="none" stroke="#0038b8" stroke-width="1.1"/>';
    } else if (cc === 'GE') {
      inner = '<rect width="24" height="18" fill="#ffffff"/><rect x="10.2" width="3.6" height="18" fill="#ff0000"/><rect y="7.2" width="24" height="3.6" fill="#ff0000"/>';
    } else {
      return `<span class="cfg-flag-fallback" title="${escapeHtml(tip)}">${escapeHtml(cc)}</span>`;
    }
    return `<svg class="cfg-flag" viewBox="0 0 24 18" role="img" aria-label="${escapeHtml(tip)}"><title>${escapeHtml(tip)}</title>${inner}</svg>`;
  }

  function createCountryMultiSelect() {
    let selected = [];
    let searchQuery = '';

    const setSelected = (codes, markDirty = false) => {
      const seen = new Set();
      selected = [];
      for (const raw of codes || []) {
        const c = String(raw || '').trim().toUpperCase();
        if (c.length === 2 && !seen.has(c)) {
          seen.add(c);
          selected.push(c);
        }
      }
      const inp = ctx?.$('input-blocked-countries');
      if (inp) inp.value = selected.join(',');
      if (markDirty) blockedCountriesDirty = true;
      renderTags();
      if (!ctx?.$('blocked-countries-dropdown')?.classList.contains('hidden')) {
        renderList();
      }
    };

    const renderTags = () => {
      if (!ctx) return;
      const { $, escapeHtml } = ctx;
      const tagsEl = $('blocked-countries-tags');
      if (!tagsEl) return;
      if (selected.length === 0) {
        tagsEl.innerHTML = `<span class="geo-ms-placeholder">${escapeHtml(t('cfg.blocked_none'))}</span>`;
        return;
      }
      tagsEl.innerHTML = selected
        .map(
          (code) =>
            `<span class="geo-chip-tag" dir="ltr">${escapeHtml(code)}<button type="button" class="geo-chip-rm" data-rm-code="${escapeHtml(code)}" aria-label="Remove ${escapeHtml(code)}">×</button></span>`
        )
        .join('');
    };

    const renderList = () => {
      if (!ctx) return;
      const { $, escapeHtml } = ctx;
      const listEl = $('blocked-countries-list');
      if (!listEl) return;

      const known = new Map(PRESET_COUNTRIES);
      for (const c of selected) {
        if (!known.has(c)) known.set(c, c);
      }

      const q = searchQuery.trim().toLowerCase();
      const items = [];
      for (const [code, name] of known.entries()) {
        if (!q || code.toLowerCase().includes(q) || name.toLowerCase().includes(q)) {
          items.push([code, name]);
        }
      }

      let html = '';
      const qUpper = searchQuery.trim().toUpperCase();
      if (/^[A-Z]{2}$/.test(qUpper) && !known.has(qUpper)) {
        html += `<button type="button" class="geo-ms-item" data-add-code="${escapeHtml(qUpper)}">
          <span class="geo-ms-item-left"><span class="geo-ms-code">+</span><span>${escapeHtml(t('cfg.blocked_add_custom', { code: qUpper }))}</span></span>
        </button>`;
      }

      if (items.length === 0 && !html) {
        listEl.innerHTML = `<div class="app-picker-empty">${escapeHtml(t('cfg.blocked_empty'))}</div>`;
        return;
      }

      html += items
        .map(([code, name]) => {
          const isSel = selected.includes(code);
          return `<button type="button" class="geo-ms-item ${isSel ? 'is-selected' : ''}" data-code="${escapeHtml(code)}">
            <span class="geo-ms-item-left">
              <input type="checkbox" ${isSel ? 'checked' : ''} tabindex="-1" style="pointer-events:none" />
              <span class="geo-ms-code">${escapeHtml(code)}</span>
              <span>${escapeHtml(name)}</span>
            </span>
          </button>`;
        })
        .join('');
      listEl.innerHTML = html;
    };

    const isOpen = () => !ctx?.$('blocked-countries-dropdown')?.classList.contains('hidden');

    const setOpen = (open) => {
      const { $ } = ctx;
      const dd = $('blocked-countries-dropdown');
      const trig = $('blocked-countries-trigger');
      if (!dd || !trig) return;
      if (open) {
        dd.classList.remove('hidden');
        trig.setAttribute('aria-expanded', 'true');
        searchQuery = '';
        $('blocked-countries-search').value = '';
        renderList();
        setTimeout(() => $('blocked-countries-search').focus(), 20);
      } else {
        dd.classList.add('hidden');
        trig.setAttribute('aria-expanded', 'false');
      }
    };

    const toggleCode = (code) => {
      const c = String(code || '').trim().toUpperCase();
      if (c.length !== 2) return;
      if (selected.includes(c)) {
        setSelected(selected.filter((x) => x !== c), true);
      } else {
        setSelected([...selected, c], true);
      }
    };

    const bind = () => {
      const { $ } = ctx;
      $('blocked-countries-trigger').addEventListener('click', (e) => {
        const rm = e.target.closest('.geo-chip-rm');
        if (rm) {
          e.stopPropagation();
          toggleCode(rm.dataset.rmCode);
          return;
        }
        setOpen(!isOpen());
      });
      $('blocked-countries-trigger').addEventListener('keydown', (e) => {
        if (e.target.closest('.geo-chip-rm')) return;
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          setOpen(!isOpen());
        } else if (e.key === 'Escape' && isOpen()) {
          e.preventDefault();
          setOpen(false);
        }
      });
      $('blocked-countries-search').addEventListener('input', (e) => {
        searchQuery = e.target.value;
        renderList();
      });
      $('blocked-countries-search').addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
          setOpen(false);
        } else if (e.key === 'Enter') {
          e.preventDefault();
          const qUpper = searchQuery.trim().toUpperCase();
          if (/^[A-Z]{2}$/.test(qUpper) && !selected.includes(qUpper)) {
            toggleCode(qUpper);
            searchQuery = '';
            $('blocked-countries-search').value = '';
            renderList();
          }
        }
      });
      $('blocked-countries-list').addEventListener('click', (e) => {
        const addBtn = e.target.closest('[data-add-code]');
        if (addBtn) {
          toggleCode(addBtn.dataset.addCode);
          searchQuery = '';
          $('blocked-countries-search').value = '';
          renderList();
          return;
        }
        const item = e.target.closest('[data-code]');
        if (item) toggleCode(item.dataset.code);
      });
      document.addEventListener('click', (e) => {
        if (!e.target.closest('#blocked-countries-picker')) {
          setOpen(false);
        }
      });
    };

    return {
      bind,
      isOpen,
      sync(codes) { setSelected(codes, false); },
      getSelected() { return [...selected]; },
    };
  }

  function configMetaLabel(c) {
    const h = c.lastHealth;
    if (!h) return '';
    if (!h.reachable) return t('cfg.meta_dead');
    if (h.geoBlocked) return t('cfg.meta_geo', { country: h.countryCode ? ' ' + h.countryCode : '' });
    return ` [${h.countryCode ? h.countryCode + ' ' : ''}${h.latencyMs}ms]`;
  }

  function createConfigPicker({ pickerId, inputId, triggerId, triggerTextId, dropdownId, searchId, listId, emptyLabel, onSelect }) {
    let searchQuery = '';

    const setOpen = (open) => {
      const { $ } = ctx;
      const dd = $(dropdownId);
      const trig = $(triggerId);
      if (!dd || !trig) return;
      if (open && !trig.disabled) {
        dd.classList.remove('hidden');
        trig.setAttribute('aria-expanded', 'true');
        searchQuery = '';
        $(searchId).value = '';
        renderList();
        setTimeout(() => $(searchId).focus(), 20);
      } else {
        dd.classList.add('hidden');
        trig.setAttribute('aria-expanded', 'false');
      }
    };

    const updateTrigger = () => {
      const { $ } = ctx;
      const inp = $(inputId);
      const txt = $(triggerTextId);
      if (!inp || !txt) return;
      const configs = ctx.state.snapshot?.configs || [];
      const cur = configs.find((c) => c.id === inp.value);
      if (cur) {
        txt.textContent = `${cur.name} (${cur.protocol.toUpperCase()})${configMetaLabel(cur)}`;
      } else {
        txt.textContent = `${emptyLabel} (${configs.length})`;
      }
    };

    const renderList = () => {
      const { $, escapeHtml } = ctx;
      const listEl = $(listId);
      const inp = $(inputId);
      if (!listEl || !inp) return;
      const configs = ctx.state.snapshot?.configs || [];
      const q = searchQuery.trim().toLowerCase();
      const filtered = configs.filter(
        (c) =>
          !q ||
          (c.name || '').toLowerCase().includes(q) ||
          (c.server || '').toLowerCase().includes(q) ||
          (c.protocol || '').toLowerCase().includes(q) ||
          (c.lastHealth?.countryCode || '').toLowerCase().includes(q)
      );

      if (filtered.length === 0) {
        listEl.innerHTML = `<div class="app-picker-empty">${escapeHtml(t('cfg.picker_empty'))}</div>`;
        return;
      }

      const shown = filtered.slice(0, PICKER_RENDER_CAP);
      let html = shown
        .map((c) => {
          const selectedCls = c.id === inp.value ? 'is-selected' : '';
          const h = c.lastHealth;
          let metaHtml = escapeHtml(c.server);
          if (h) {
            if (!h.reachable) metaHtml = `<span style="color:var(--accent-red)">${escapeHtml(t('cfg.meta_down_short'))}</span>`;
            else if (h.geoBlocked) metaHtml = `<span style="color:var(--accent-amber)">${escapeHtml(t('cfg.meta_geo_short', { country: h.countryCode || '' }))}</span>`;
            else metaHtml = `<span style="color:var(--accent-green)">${escapeHtml(h.countryCode || '')} ${h.latencyMs}ms</span>`;
          }
          return `<button type="button" class="app-picker-item ${selectedCls}" data-cfg-id="${escapeHtml(c.id)}">
            <span class="app-picker-item-left">
              ${c.favorite ? '<span class="app-picker-fav" aria-hidden="true">♥</span>' : ''}
              <span class="proto-badge">${escapeHtml(c.protocol)}</span>
              <span class="app-picker-name">${escapeHtml(c.name)}</span>
            </span>
            <span class="app-picker-meta">${metaHtml}</span>
          </button>`;
        })
        .join('');
      if (filtered.length > shown.length) {
        html += `<div class="app-picker-empty" style="padding:8px;font-size:11px">${escapeHtml(t('cfg.picker_more', { shown: shown.length, total: filtered.length }))}</div>`;
      }
      listEl.innerHTML = html;
    };

    const bind = () => {
      const { $ } = ctx;
      $(triggerId).addEventListener('click', () => {
        const isOpen = !$(dropdownId).classList.contains('hidden');
        setOpen(!isOpen);
      });
      $(searchId).addEventListener('input', (e) => {
        searchQuery = e.target.value;
        renderList();
      });
      $(searchId).addEventListener('keydown', (e) => {
        if (e.key === 'Escape') setOpen(false);
      });
      $(listId).addEventListener('click', (e) => {
        const item = e.target.closest('.app-picker-item');
        if (!item) return;
        const id = item.dataset.cfgId || '';
        $(inputId).value = id;
        updateTrigger();
        setOpen(false);
        if (onSelect) onSelect(id);
      });
      document.addEventListener('click', (e) => {
        if (!e.target.closest(`#${pickerId}`)) {
          setOpen(false);
        }
      });
    };

    return {
      bind,
      sync(value) {
        const { $ } = ctx;
        const configs = ctx.state.snapshot?.configs || [];
        const inp = $(inputId);
        if (value !== undefined && inp) {
          inp.value = value && configs.some((c) => c.id === value) ? value : '';
        }
        updateTrigger();
        if (!$(dropdownId)?.classList.contains('hidden')) {
          renderList();
        }
      },
      setDisabled(disabled) {
        const trig = ctx.$(triggerId);
        if (trig) trig.disabled = !!disabled;
      },
    };
  }

  function coreModeLabel(mode) {
    if (mode === 'tunnel') return t('core.mode_tunnel');
    if (mode === 'hybrid') return t('core.mode_hybrid');
    return t('core.mode_proxy');
  }

  function formatBytes(b) {
    if (!b || b <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let v = b;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function formatRelativeTime(iso) {
    if (!iso || iso.startsWith('0001')) return '-';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '-';
    return d.toLocaleTimeString('en-GB', { hour12: false });
  }

  function formatSubHost(rawUrl) {
    const u = String(rawUrl || '').trim();
    if (!u) return '';
    try {
      return new URL(u).host || u;
    } catch {
      return u.replace(/^[a-zA-Z]+:\/\//, '').split('/')[0] || u;
    }
  }

  function formatDurationHMS(sec) {
    const s = Math.max(0, Math.floor(sec));
    const days = Math.floor(s / 86400);
    const hrs = Math.floor((s % 86400) / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const secs = s % 60;
    const pad = (n) => String(n).padStart(2, '0');
    const hms = `${pad(hrs)}:${pad(mins)}:${pad(secs)}`;
    return days > 0 ? `${days}d ${hms}` : hms;
  }

  function updateUptimeBadge() {
    if (!ctx) return;
    const badge = ctx.$('core-uptime-badge');
    if (!badge) return;
    if (!coreConnectedAtUnix) {
      badge.classList.add('hidden');
      return;
    }
    const elapsed = Math.floor(Date.now() / 1000) - coreConnectedAtUnix;
    badge.textContent = `⏱ ${formatDurationHMS(elapsed)}`;
    badge.classList.remove('hidden');
  }

  function renderHealthBadge(cfg, isTesting) {
    const { escapeHtml } = ctx;
    if (isTesting) {
      return `<span class="pill pill-tunnel" style="font-size:11px">${escapeHtml(t('cfg.health_testing'))}</span>`;
    }
    const h = cfg.lastHealth;
    if (!h) {
      return `<span class="pill pill-muted" style="font-size:11px">${escapeHtml(t('cfg.health_untested'))}</span>`;
    }
    if (!h.reachable) {
      const msg = h.error || t('cfg.health_dead');
      return `<span class="geo-badge dead" title="${escapeHtml(msg)}">${escapeHtml(t('cfg.health_dead'))}</span>`;
    }
    if (h.geoBlocked) {
      const ctry = h.countryCode ? ` (${h.countryCode})` : '';
      const label = t('cfg.health_geoblocked', { country: ctry });
      return `<span class="geo-badge geo-err" title="${escapeHtml(h.geoReason || label)}">${escapeHtml(label)}</span>`;
    }
    const ctry = h.countryCode ? `${h.countryCode} • ` : '';
    const st = h.statusCode ? `HTTP ${h.statusCode} • ` : '';
    return `<span class="geo-badge ok" dir="ltr" title="${escapeHtml(h.exitIp ? 'IP: ' + h.exitIp : '')}">${escapeHtml(ctry)}${escapeHtml(st)}${h.latencyMs}ms</span>`;
  }

  function render(snap) {
    if (!ctx || !snap) return;
    const { $, escapeHtml } = ctx;
    const configs = snap.configs || [];
    if (streamedHealth.size > 0) {
      for (let i = 0; i < configs.length; i++) {
        const latest = streamedHealth.get(configs[i].id);
        if (!latest) continue;
        const curMs = configs[i].lastHealth?.testedAt ? new Date(configs[i].lastHealth.testedAt).getTime() : 0;
        const latMs = latest.testedAt ? new Date(latest.testedAt).getTime() : 0;
        if (latMs >= curMs) {
          configs[i].lastHealth = latest;
        }
      }
    }
    const subs = snap.subscriptions || [];
    const core = snap.coreStatus || {};

    $('configs-count').textContent = String(configs.length);

    // 1. Standalone Core Status & Controls
    const btnToggle = $('btn-core-toggle');
    if (coreTogglePending === 'connecting') {
      btnToggle.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${escapeHtml(t('core.connecting'))}</span>`;
      btnToggle.className = 'btn btn-primary is-loading';
      btnToggle.disabled = true;
    } else if (coreTogglePending === 'disconnecting') {
      btnToggle.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${escapeHtml(t('core.disconnecting'))}</span>`;
      btnToggle.className = 'btn btn-danger is-loading';
      btnToggle.disabled = true;
    } else if (core.active) {
      btnToggle.textContent = t('core.disconnect');
      btnToggle.className = 'btn btn-danger';
      btnToggle.disabled = false;
    } else {
      btnToggle.textContent = t('core.connect');
      btnToggle.className = 'btn btn-primary';
      btnToggle.disabled = false;
    }

    if (!coreSettingsDirty) {
      $('select-core-mode').value = core.mode || 'proxy';
      $('select-core-selection').value = snap.coreSelectionMode || 'auto';
      $('chk-core-sysproxy').checked = !!snap.coreSetSystemProxy;
      $('chk-core-allow-lan').checked = !!snap.coreAllowLan;
      const ksChk = $('chk-core-killswitch');
      if (ksChk) ksChk.checked = !!snap.coreKillSwitch;
      const ipv6Chk = $('chk-core-block-ipv6');
      if (ipv6Chk) ipv6Chk.checked = snap.coreBlockIpv6 !== false;
      $('chk-sub-autoupdate').checked = !!snap.subAutoUpdateEnabled;
      const mins = String(snap.subAutoUpdateMinutes || 360);
      if (Array.from($('select-sub-interval').options).some((o) => o.value === mins)) {
        $('select-sub-interval').value = mins;
      }
      if (document.activeElement !== $('input-healthcheck-url')) {
        $('input-healthcheck-url').value = snap.healthCheckUrl || 'https://www.google.com/generate_204';
      }
      if (!blockedCountriesDirty && geoPicker && !geoPicker.isOpen()) {
        geoPicker.sync(snap.blockedCountries || []);
      }
    }

    if (pickers.coreManual) {
      const isAuto = $('select-core-selection').value === 'auto';
      if (!coreSettingsDirty) {
        pickers.coreManual.sync(isAuto ? (core.activeConfigId || '') : (snap.coreSelectedConfigId || core.activeConfigId || ''));
      } else {
        pickers.coreManual.sync();
      }
      pickers.coreManual.setDisabled(isAuto);
    }
    if (pickers.appAdd) {
      pickers.appAdd.sync();
    }
    if (pickers.appEdit) {
      pickers.appEdit.sync();
    }

    const pill = $('core-status-pill');
    const summary = $('core-status-summary');
    const detail = $('core-status-detail');
    if (core.active) {
      pill.className = 'pill pill-ok';
      pill.textContent = t('core.status_connected', { mode: coreModeLabel(core.mode) });
      if (core.activeConfigName) {
        summary.innerHTML = `<span class="core-status-summary-k">${escapeHtml(t('core.chip_node'))}</span><span>${escapeHtml(core.activeConfigName)}</span>`;
        summary.classList.remove('hidden');
      } else {
        summary.innerHTML = '';
        summary.classList.add('hidden');
      }

      const chips = [];
      if (core.activeCountry) {
        chips.push(`<span class="core-chip core-chip-loc"><span class="core-chip-k">${escapeHtml(t('core.chip_location'))}</span><strong class="core-chip-v">${escapeHtml(core.activeCountry)}</strong></span>`);
      }
      if (core.activeLatencyMs) {
        const ms = Number(core.activeLatencyMs);
        const pingCls = ms < 500 ? 'ping-good' : (ms < 1200 ? 'ping-mid' : 'ping-high');
        chips.push(`<span class="core-chip core-chip-ping ${pingCls}" dir="ltr"><span class="core-chip-k">${escapeHtml(t('core.chip_ping'))}</span><strong class="core-chip-v">${escapeHtml(String(ms))} ms</strong></span>`);
      }
      if (core.tunInterface) {
        chips.push(`<span class="core-chip core-chip-tun" dir="ltr"><span class="core-chip-k">${escapeHtml(t('core.chip_tun'))}</span><strong class="core-chip-v">${escapeHtml(core.tunInterface)}</strong></span>`);
      }
      if (core.systemProxySet) {
        chips.push(`<span class="core-chip core-chip-ok">${escapeHtml(t('core.status_sysproxy_on'))}</span>`);
      }
      if (core.killSwitchActive) {
        chips.push(`<span class="core-chip core-chip-warn">${escapeHtml(t('core.status_ks_on'))}</span>`);
      }
      if (core.ipv6Blocked) {
        chips.push(`<span class="core-chip core-chip-ok">${escapeHtml(t('core.status_ipv6_guard'))}</span>`);
      }
      if (core.tunnelActive) {
        const downSpd = `${formatBytes(core.speedDownBps || 0)}/s`;
        const upSpd = `${formatBytes(core.speedUpBps || 0)}/s`;
        const vol = formatBytes((core.bytesSent || 0) + (core.bytesRecv || 0));
        chips.push(`<span class="core-chip core-chip-speed mono" dir="ltr">↓ ${escapeHtml(downSpd)} • ↑ ${escapeHtml(upSpd)} (${escapeHtml(vol)})</span>`);
      }
      if (core.failoverCount > 0) {
        chips.push(`<span class="core-chip core-chip-warn">${escapeHtml(t('core.status_failover', { count: core.failoverCount }))}</span>`);
      }
      if (core.allowLan && core.lanProxyAddrs?.length) {
        const addrBtns = core.lanProxyAddrs
          .map((addr) => `<button type="button" class="core-lan-addr" data-copy-addr="${escapeHtml(addr)}" title="${escapeHtml(t('core.chip_copy_hint', { addr }))}">${escapeHtml(addr)}</button>`)
          .join('');
        chips.push(`<span class="core-lan-group"><span class="core-chip-k">${escapeHtml(t('core.chip_lan'))}</span>${addrBtns}</span>`);
      } else if (core.allowLan) {
        chips.push(`<span class="core-chip core-chip-ok">${escapeHtml(t('core.status_lan_active'))}</span>`);
      }
      detail.innerHTML = chips.length
        ? `<div class="core-status-chips">${chips.join('')}</div>`
        : escapeHtml(t('core.status_active'));
    } else if (core.lastError) {
      pill.className = 'pill pill-err';
      pill.textContent = t('core.status_error');
      summary.innerHTML = '';
      summary.classList.add('hidden');
      detail.innerHTML = `<span style="color:var(--accent-red)">${escapeHtml(core.lastError)}</span>`;
    } else {
      pill.className = 'pill pill-muted';
      pill.textContent = t('core.status_disconnected');
      summary.innerHTML = '';
      summary.classList.add('hidden');
      const readyText = t('core.status_ready_count', { count: configs.filter((c) => c.enabled).length });
      if (core.allowLan) {
        detail.innerHTML = `<div class="core-status-chips"><span>${escapeHtml(readyText)}</span><span class="core-chip core-chip-ok">${escapeHtml(t('core.status_lan_on'))}</span></div>`;
      } else {
        detail.textContent = readyText;
      }
    }

    coreConnectedAtUnix = core.active && core.connectedAtUnix > 0 ? core.connectedAtUnix : 0;
    updateUptimeBadge();

    const ksBanner = $('core-killswitch-banner');
    if (ksBanner) {
      ksBanner.classList.toggle('hidden', !(!core.active && core.killSwitchActive));
    }

    // 2. Subscriptions table (skip DOM rebuild when unchanged)
    if ($('subs-count-badge')) $('subs-count-badge').textContent = String(subs.length);
    const activeLang = window.VexelI18n?.getLang() || 'en';
    const subsSig = JSON.stringify({ lang: activeLang, subs });
    if (subsSig !== lastSubsRenderSig) {
      lastSubsRenderSig = subsSig;
      const subsBody = $('subs-tbody');
      subsBody.innerHTML = '';
      if (subs.length === 0) {
        $('subs-empty').classList.remove('hidden');
      } else {
        $('subs-empty').classList.add('hidden');
        const subFrag = document.createDocumentFragment();
        for (const s of subs) {
          const tr = document.createElement('tr');
          if (!s.enabled) tr.className = 'disabled-row';
          const used = (s.uploadBytes || 0) + (s.downloadBytes || 0);
          const badges = [];
          if (s.totalBytes > 0) {
            const pct = Math.max(0, Math.min(100, Math.round((used / s.totalBytes) * 100)));
            const barCls = pct >= 90 ? 'crit' : (pct >= 75 ? 'warn' : 'ok');
            badges.push(`
              <div class="sub-badge sub-quota-badge">
                <div class="sub-badge-row">
                  <span class="sub-badge-k">${escapeHtml(t('sub.chip_usage'))}</span>
                  <span class="sub-badge-v mono" dir="ltr">${escapeHtml(formatBytes(used))} / ${escapeHtml(formatBytes(s.totalBytes))}</span>
                  <span class="sub-pct ${barCls}" dir="ltr">${pct}%</span>
                </div>
                <div class="sub-progress-track">
                  <div class="sub-progress-fill ${barCls}" style="width:${pct}%"></div>
                </div>
              </div>
            `);
          }
          if (s.expireUnix > 0) {
            const expMs = s.expireUnix * 1000;
            const dateLoc = activeLang === 'fa' ? 'fa-IR' : 'en-US';
            const faDate = new Intl.DateTimeFormat(dateLoc, { year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(expMs));
            const diffDays = Math.ceil((expMs - Date.now()) / 86400000);
            if (diffDays <= 0) {
              badges.push(`
                <div class="sub-badge sub-exp-badge err">
                  <span class="sub-badge-k">${escapeHtml(t('sub.chip_expires'))}</span>
                  <span class="sub-badge-v mono" dir="ltr">${escapeHtml(faDate)}</span>
                  <span class="sub-days err">${escapeHtml(t('sub.chip_expired'))}</span>
                </div>
              `);
            } else {
              const expCls = diffDays <= 7 ? 'warn' : 'ok';
              badges.push(`
                <div class="sub-badge sub-exp-badge ${expCls}">
                  <span class="sub-badge-k">${escapeHtml(t('sub.chip_expires'))}</span>
                  <span class="sub-badge-v mono" dir="ltr">${escapeHtml(faDate)}</span>
                  <span class="sub-days ${expCls}">${escapeHtml(t('sub.chip_days_left', { days: diffDays }))}</span>
                </div>
              `);
            }
          }
          const metaBadges = badges.length ? `<div class="sub-badges">${badges.join('')}</div>` : '';
          const errTxt = s.lastError ? `<div class="sub-meta" style="color:var(--accent-red)">${escapeHtml(s.lastError)}</div>` : '';
          tr.innerHTML = `
            <td>
              <label class="switch">
                <input type="checkbox" class="sub-toggle" data-id="${escapeHtml(s.id)}" ${s.enabled ? 'checked' : ''} />
                <span class="slider"></span>
              </label>
            </td>
            <td>
              <strong class="sub-name-title" style="display:block" title="${escapeHtml(s.name)}">${escapeHtml(s.name)}</strong>
              <div class="sub-meta mono sub-url-clip" dir="ltr" title="${escapeHtml(s.url)}">${escapeHtml(formatSubHost(s.url))}</div>
              ${metaBadges}${errTxt}
            </td>
            <td><button type="button" class="count-badge sub-nodes-jump" data-id="${escapeHtml(s.id)}" title="${escapeHtml(t('sub.jump_nodes'))}">${s.nodeCount || 0}</button></td>
            <td class="mono">${formatRelativeTime(s.lastUpdatedAt)}</td>
            <td>
              <div class="sub-actions-row">
                <button type="button" class="btn-icon-sm sub-copy" data-id="${escapeHtml(s.id)}" title="${escapeHtml(t('sub.copy_url'))}" aria-label="${escapeHtml(t('sub.copy_url'))}"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
                <button type="button" class="btn-icon-sm sub-qr" data-id="${escapeHtml(s.id)}" title="${escapeHtml(t('sub.qr_btn'))}" aria-label="${escapeHtml(t('sub.qr_btn'))}"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM14 20h2"/></svg></button>
                <button type="button" class="btn-icon-edit sub-edit" data-id="${escapeHtml(s.id)}">${escapeHtml(t('sub.edit'))}</button>
                <button type="button" class="btn btn-ghost btn-xs sub-refresh" data-id="${escapeHtml(s.id)}">${escapeHtml(t('sub.refresh'))}</button>
                <button type="button" class="btn-icon-del sub-del" data-id="${escapeHtml(s.id)}">${escapeHtml(t('sub.delete'))}</button>
              </div>
            </td>
          `;
          subFrag.appendChild(tr);
        }
        subsBody.appendChild(subFrag);
      }
    }

    // 3. Configs table (grouped by subscription + manual, collapsible)
    const subNameById = {};
    for (const s of subs) subNameById[s.id] = s.name;

    const countryCounts = new Map();
    let unknownCountryCount = 0;
    for (const c of configs) {
      const cc = String(c.lastHealth?.countryCode || '').trim().toUpperCase();
      if (cc) countryCounts.set(cc, (countryCounts.get(cc) || 0) + 1);
      else unknownCountryCount++;
    }
    const sortedCountries = Array.from(countryCounts.entries()).sort((a, b) => a[0].localeCompare(b[0]));
    const filterSelect = $('select-config-country-filter');
    if (filterSelect) {
      const sig = `${window.VexelI18n?.getLang() || 'en'}|${configs.length}|${unknownCountryCount}|${sortedCountries.map(([k, v]) => `${k}:${v}`).join(',')}`;
      if (sig !== lastCountryOptionsSig) {
        lastCountryOptionsSig = sig;
        let opts = `<option value="">${escapeHtml(t('cfg.filter_country_all', { count: configs.length }))}</option>`;
        for (const [cc, cnt] of sortedCountries) {
          opts += `<option value="${escapeHtml(cc)}">${escapeHtml(cc)} — ${escapeHtml(countryNameByCode(cc))} (${cnt})</option>`;
        }
        if (unknownCountryCount > 0) {
          opts += `<option value="__unknown__">${escapeHtml(t('cfg.filter_country_unknown', { count: unknownCountryCount }))}</option>`;
        }
        filterSelect.innerHTML = opts;
        if (
          configCountryFilter &&
          Array.from(filterSelect.options).some((o) => o.value === configCountryFilter)
        ) {
          filterSelect.value = configCountryFilter;
        } else {
          configCountryFilter = '';
          filterSelect.value = '';
        }
      }
    }

    const favCount = configs.filter((c) => !!c.favorite).length;
    const favCountEl = $('configs-fav-count');
    if (favCountEl) favCountEl.textContent = String(favCount);
    const favFilterBtn = $('btn-config-fav-filter');
    if (favFilterBtn) {
      favFilterBtn.classList.toggle('active', configFavoritesOnly);
      favFilterBtn.setAttribute('aria-pressed', configFavoritesOnly ? 'true' : 'false');
    }

    const q = configSearch.trim().toLowerCase();
    const cfgSig = JSON.stringify({
      lang: activeLang,
      q,
      cc: configCountryFilter,
      favOnly: configFavoritesOnly,
      sort: configSort,
      collapsed: Array.from(collapsedGroups).sort(),
      limits: Array.from(groupShowLimits.entries()).sort(),
      testing: Array.from(testingIds).sort(),
      activeId: core.active ? core.activeConfigId : '',
      subs: subs.map((s) => `${s.id}:${s.name}`),
      configs: configs.map((c) => [c.id, c.name, c.enabled, c.favorite, c.protocol, c.server, c.port, c.subscriptionId, c.lastHealth?.reachable, c.lastHealth?.geoBlocked, c.lastHealth?.countryCode, c.lastHealth?.latencyMs, c.lastHealth?.statusCode, c.lastHealth?.testedAt]),
    });

    if (cfgSig !== lastConfigsRenderSig) {
      lastConfigsRenderSig = cfgSig;
      const filtered = configs.filter((c) => {
        if (configFavoritesOnly && !c.favorite) return false;
        if (configCountryFilter) {
          const cc = String(c.lastHealth?.countryCode || '').trim().toUpperCase();
          if (configCountryFilter === '__unknown__') {
            if (cc !== '') return false;
          } else if (cc !== configCountryFilter) {
            return false;
          }
        }
        return (
          !q ||
          (c.name || '').toLowerCase().includes(q) ||
          (c.server || '').toLowerCase().includes(q) ||
          (c.protocol || '').toLowerCase().includes(q) ||
          (c.lastHealth?.countryCode || '').toLowerCase().includes(q) ||
          (subNameById[c.subscriptionId] || '').toLowerCase().includes(q)
        );
      });

      const cfgBody = $('configs-tbody');
      cfgBody.innerHTML = '';
      const emptyEl = $('configs-empty');
      if (filtered.length === 0) {
        if (emptyEl) {
          emptyEl.textContent = configFavoritesOnly && configs.length > 0 ? t('cfg.fav_empty') : t('cfg.empty');
          emptyEl.classList.remove('hidden');
        }
      } else {
        if (emptyEl) emptyEl.classList.add('hidden');

        const groups = [];
        const groupIndex = new Map();
        const ensureGroup = (key, title, isSub) => {
          if (groupIndex.has(key)) return groupIndex.get(key);
          const g = { key, title, isSub, items: [] };
          groupIndex.set(key, g);
          groups.push(g);
          return g;
        };

        const manualItems = filtered.filter((c) => !c.subscriptionId);
        if (manualItems.length > 0) {
          const g = ensureGroup('manual', t('cfg.group_manual'), false);
          g.items.push(...manualItems);
        }

        for (const s of subs) {
          const subItems = filtered.filter((c) => c.subscriptionId === s.id);
          if (subItems.length > 0) {
            const g = ensureGroup(s.id, s.name, true);
            g.items.push(...subItems);
          }
        }

        for (const c of filtered) {
          if (c.subscriptionId && !groupIndex.has(c.subscriptionId)) {
            const g = ensureGroup(c.subscriptionId, subNameById[c.subscriptionId] || t('cfg.group_sub'), true);
            g.items.push(c);
          }
        }

        const cfgFrag = document.createDocumentFragment();
        for (const g of groups) {
          const isCollapsed = !q && !configCountryFilter && !configFavoritesOnly && collapsedGroups.has(g.key);
          const healthyCount = g.items.filter((c) => c.lastHealth && c.lastHealth.reachable && !c.lastHealth.geoBlocked).length;
          const hasActive = core.active && g.items.some((c) => c.id === core.activeConfigId);

          const hdr = document.createElement('tr');
          hdr.className = `cfg-group-row${isCollapsed ? ' is-collapsed' : ''}`;
          hdr.dataset.group = g.key;
          hdr.tabIndex = 0;
          hdr.setAttribute('role', 'button');
          hdr.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
          hdr.innerHTML = `
            <td colspan="6">
              <div class="cfg-group-head">
                <div class="cfg-group-title">
                  <span class="cfg-group-chevron" aria-hidden="true">▾</span>
                  <span>${escapeHtml(g.title)}</span>
                  <span class="pill pill-muted" style="padding:1px 7px;font-size:10.5px">${escapeHtml(g.isSub ? t('cfg.group_sub') : t('cfg.group_manual'))}</span>
                  ${hasActive ? `<span class="pill pill-ok" style="padding:1px 7px;font-size:10.5px">${escapeHtml(t('cfg.group_connected'))}</span>` : ''}
                </div>
                <div class="cfg-group-meta">
                  ${healthyCount > 0 ? `<span class="pill pill-ok" style="padding:1px 8px;font-size:11px">${escapeHtml(t('cfg.group_healthy', { count: healthyCount }))}</span>` : ''}
                  <span class="count-badge">${escapeHtml(t('cfg.group_nodes', { count: g.items.length }))}</span>
                </div>
              </div>
            </td>
          `;
          cfgFrag.appendChild(hdr);

          if (isCollapsed) continue;

          const items = [...g.items];
          if (configSort.key) {
            const mul = configSort.dir === 'desc' ? -1 : 1;
            items.sort((a, b) => {
              if (configSort.key === 'name') {
                return mul * String(a.name || '').localeCompare(String(b.name || ''), activeLang);
              }
              if (configSort.key === 'protocol') {
                return mul * String(a.protocol || '').localeCompare(String(b.protocol || ''));
              }
              if (configSort.key === 'ping') {
                const ha = a.lastHealth;
                const hb = b.lastHealth;
                const pa = ha && ha.reachable && ha.latencyMs > 0 ? ha.latencyMs : Number.MAX_SAFE_INTEGER;
                const pb = hb && hb.reachable && hb.latencyMs > 0 ? hb.latencyMs : Number.MAX_SAFE_INTEGER;
                if (pa === Number.MAX_SAFE_INTEGER && pb === Number.MAX_SAFE_INTEGER) return 0;
                if (pa === Number.MAX_SAFE_INTEGER) return 1;
                if (pb === Number.MAX_SAFE_INTEGER) return -1;
                return mul * (pa - pb);
              }
              return 0;
            });
          }

          const limit = groupShowLimits.get(g.key) || DEFAULT_GROUP_LIMIT;
          const visibleItems = items.slice(0, limit);
          for (const c of visibleItems) {
            const tr = document.createElement('tr');
            tr.dataset.cfgRowId = c.id;
            const isCurrent = core.active && core.activeConfigId === c.id;
            if (!c.enabled) tr.className = 'disabled-row';
            else if (isCurrent) tr.className = 'is-active-node';

            const activeTag = isCurrent ? ` <span class="pill pill-ok" style="padding:1px 6px;font-size:10px">${escapeHtml(t('cfg.node_connected'))}</span>` : '';
            const flagHtml = renderCountryFlagSVG(c.lastHealth?.countryCode);
            const isNodeTesting = testingIds.has(c.id);
            const isFav = !!c.favorite;
            const favBtn = `<button type="button" class="cfg-fav-btn ${isFav ? 'is-fav' : ''}" data-id="${escapeHtml(c.id)}" data-fav="${isFav ? '1' : '0'}" aria-pressed="${isFav ? 'true' : 'false'}" title="${escapeHtml(t(isFav ? 'cfg.fav_remove' : 'cfg.fav_add'))}"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"/></svg></button>`;

            tr.innerHTML = `
              <td>
                <label class="switch">
                  <input type="checkbox" class="cfg-toggle" data-id="${escapeHtml(c.id)}" ${c.enabled ? 'checked' : ''} />
                  <span class="slider"></span>
                </label>
              </td>
              <td>
                <div class="cfg-name-cell">${favBtn}<span class="cfg-flag-slot">${flagHtml}</span><strong>${escapeHtml(c.name)}</strong>${activeTag}</div>
              </td>
              <td><span class="proto-badge">${escapeHtml(c.protocol)}</span></td>
              <td class="mono" dir="ltr">${escapeHtml(c.server)}:${c.port}</td>
              <td class="cfg-health-cell">${renderHealthBadge(c, isNodeTesting)}</td>
              <td>
                <div class="cfg-action-row">
                  <button type="button" class="btn btn-secondary btn-xs cfg-use" data-id="${escapeHtml(c.id)}" ${isCurrent ? `disabled title="${escapeHtml(t('cfg.in_use_title'))}"` : ''}>${escapeHtml(t('cfg.btn_use'))}</button>
                  <button type="button" class="btn btn-ghost btn-xs cfg-test" data-id="${escapeHtml(c.id)}">${escapeHtml(t('cfg.btn_test'))}</button>
                  <button type="button" class="btn-icon-sm cfg-copy" data-id="${escapeHtml(c.id)}" title="${escapeHtml(t('cfg.btn_copy'))}" aria-label="${escapeHtml(t('cfg.btn_copy'))}"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>
                  <button type="button" class="btn-icon-sm cfg-qr" data-id="${escapeHtml(c.id)}" title="${escapeHtml(t('cfg.btn_qr'))}" aria-label="${escapeHtml(t('cfg.btn_qr'))}"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM14 20h2"/></svg></button>
                  <button type="button" class="btn-icon-sm cfg-edit" data-id="${escapeHtml(c.id)}" title="${escapeHtml(t('cfg.btn_edit'))}" aria-label="${escapeHtml(t('cfg.btn_edit'))}"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg></button>
                  <button type="button" class="btn-icon-del cfg-del" data-id="${escapeHtml(c.id)}">${escapeHtml(t('cfg.btn_del'))}</button>
                </div>
              </td>
            `;
            cfgFrag.appendChild(tr);
          }
          if (items.length > visibleItems.length) {
            const moreRow = document.createElement('tr');
            moreRow.className = 'table-cap-row';
            moreRow.innerHTML = `<td colspan="6"><button type="button" class="btn btn-ghost btn-xs cfg-group-more" data-group="${escapeHtml(g.key)}">${escapeHtml(t('cfg.group_show_more', { count: items.length - visibleItems.length }))}</button></td>`;
            cfgFrag.appendChild(moreRow);
          }
        }
        cfgBody.appendChild(cfgFrag);
      }
    }
    updateSmartImportPreview();
    updateScrollNodesFab();
  }

  function syncCoreSettingsFromUI() {
    const { $, api, toast, applySnapshot } = ctx;
    const mySeq = ++coreSyncSeq;
    const countries = geoPicker
      ? geoPicker.getSelected()
      : ($('input-blocked-countries').value || '')
          .split(',')
          .map((s) => s.trim().toUpperCase())
          .filter((s) => s.length === 2);

    return api('PUT', '/api/core/settings', {
      coreMode: $('select-core-mode').value,
      coreSelectionMode: $('select-core-selection').value,
      coreSelectedConfigId: $('select-core-manual-config').value,
      coreSetSystemProxy: $('chk-core-sysproxy').checked,
      coreAllowLan: $('chk-core-allow-lan').checked,
      coreKillSwitch: !!$('chk-core-killswitch')?.checked,
      coreBlockIpv6: $('chk-core-block-ipv6') ? $('chk-core-block-ipv6').checked : true,
      subAutoUpdateEnabled: $('chk-sub-autoupdate').checked,
      subAutoUpdateMinutes: parseInt($('select-sub-interval').value, 10) || 360,
      healthCheckUrl: $('input-healthcheck-url').value.trim(),
      blockedCountries: countries,
    })
      .then((snap) => {
        if (mySeq !== coreSyncSeq) return;
        coreSettingsDirty = false;
        blockedCountriesDirty = false;
        applySnapshot(snap, true);
      })
      .catch((err) => {
        // Keep dirty flags intact on validation/network error so user's input isn't wiped!
        toast(err.message, 'err');
      });
  }

  function bindEvents() {
    const { $, api, toast, refreshStatus } = ctx;

    geoPicker = createCountryMultiSelect();
    geoPicker.bind();

    pickers.coreManual = createConfigPicker({
      pickerId: 'core-manual-picker',
      inputId: 'select-core-manual-config',
      triggerId: 'core-manual-trigger',
      triggerTextId: 'core-manual-trigger-text',
      dropdownId: 'core-manual-dropdown',
      searchId: 'core-manual-search',
      listId: 'core-manual-list',
      emptyLabel: t('core.manual_empty'),
      onSelect: async () => {
        coreSettingsDirty = true;
        await syncCoreSettingsFromUI();
      },
    });
    pickers.appAdd = createConfigPicker({
      pickerId: 'app-config-picker',
      inputId: 'select-app-config-id',
      triggerId: 'app-config-trigger',
      triggerTextId: 'app-config-trigger-text',
      dropdownId: 'app-config-dropdown',
      searchId: 'app-config-search',
      listId: 'app-config-list',
      emptyLabel: t('apps.cfg_picker_empty'),
    });
    pickers.appEdit = createConfigPicker({
      pickerId: 'edit-app-config-picker',
      inputId: 'edit-app-config-id',
      triggerId: 'edit-app-config-trigger',
      triggerTextId: 'edit-app-config-trigger-text',
      dropdownId: 'edit-app-config-dropdown',
      searchId: 'edit-app-config-search',
      listId: 'edit-app-config-list',
      emptyLabel: t('apps.cfg_picker_empty'),
    });

    pickers.coreManual.bind();
    pickers.appAdd.bind();
    pickers.appEdit.bind();

    // App form/modal conditional field visibility for Action === "config" vs "proxy"
    const syncAppFormFields = () => {
      const act = $('select-app-action').value;
      $('field-app-proxy').classList.toggle('hidden', act !== 'proxy');
      $('field-app-config').classList.toggle('hidden', act !== 'config');
      const cm = $('select-app-config-mode').value;
      $('app-config-picker').classList.toggle('hidden', act !== 'config' || cm !== 'specific');
      pickers.appAdd?.sync();
    };
    const syncEditAppFields = () => {
      const act = $('edit-app-action').value;
      $('edit-field-app-proxy').classList.toggle('hidden', act !== 'proxy');
      $('edit-field-app-config').classList.toggle('hidden', act !== 'config');
      const cm = $('edit-app-config-mode').value;
      $('edit-app-config-picker').classList.toggle('hidden', act !== 'config' || cm !== 'specific');
      pickers.appEdit?.sync($('edit-app-config-id').value);
    };
    $('select-app-action').addEventListener('change', syncAppFormFields);
    $('select-app-config-mode').addEventListener('change', syncAppFormFields);
    $('edit-app-action').addEventListener('change', syncEditAppFields);
    $('edit-app-config-mode').addEventListener('change', syncEditAppFields);
    syncAppFormFields();
    ctx.syncEditAppFields = syncEditAppFields;

    // Standalone Core connect / disconnect
    $('core-status-detail').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('.core-lan-addr');
      if (!btn) return;
      const addr = btn.dataset.copyAddr || '';
      if (!addr) return;
      try {
        await navigator.clipboard?.writeText(addr);
        btn.classList.add('copied');
        toast(t('core.copied_addr', { addr }));
        setTimeout(() => btn.classList.remove('copied'), 1200);
      } catch {
        // Fallback ignored if clipboard permission unavailable
      }
    });

    $('btn-core-toggle').addEventListener('click', async () => {
      if (coreTogglePending) return;
      const isActive = !!ctx.state.snapshot?.coreStatus?.active;
      coreTogglePending = isActive ? 'disconnecting' : 'connecting';
      render(ctx.state.snapshot);
      try {
        const snap = await api('POST', isActive ? '/api/core/stop' : '/api/core/start');
        coreTogglePending = null;
        ctx.applySnapshot(snap, true);
        toast(isActive ? t('toast.core_disconnected') : t('toast.core_connected'));
      } catch (err) {
        coreTogglePending = null;
        render(ctx.state.snapshot);
        toast(err.message, 'err');
      } finally {
        if (coreTogglePending) {
          coreTogglePending = null;
          render(ctx.state.snapshot);
        }
      }
    });

    [$('select-core-mode'), $('select-core-selection'), $('chk-core-sysproxy'), $('chk-core-allow-lan'), $('chk-core-killswitch'), $('chk-core-block-ipv6'), $('chk-sub-autoupdate'), $('select-sub-interval')].filter(Boolean).forEach((el) => {
      el.addEventListener('change', async () => {
        coreSettingsDirty = true;
        if (el.id === 'select-core-selection' && pickers.coreManual) {
          pickers.coreManual.setDisabled(el.value === 'auto');
        }
        await syncCoreSettingsFromUI();
      });
    });

    $('btn-disable-killswitch')?.addEventListener('click', async () => {
      const ksChk = $('chk-core-killswitch');
      if (ksChk) ksChk.checked = false;
      coreSettingsDirty = true;
      await syncCoreSettingsFromUI();
    });

    $('btn-save-probe-opts').addEventListener('click', async () => {
      coreSettingsDirty = true;
      await syncCoreSettingsFromUI();
      toast(t('toast.probe_saved'));
    });

    $('btn-core-failover-now').addEventListener('click', async () => {
      try {
        coreSyncSeq++;
        coreSettingsDirty = false;
        const snap = await api('POST', '/api/core/select', { mode: 'auto', configId: '' });
        ctx.applySnapshot(snap, true);
        toast(t('toast.best_reselected'));
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    const runHealthTest = async ({ configIds = null, showDoneToast = true, silentErrors = false } = {}) => {
      await executeHealthTest({ configIds, showDoneToast, silentErrors });
    };

    $('input-smart-import')?.addEventListener('input', updateSmartImportPreview);

    $('btn-smart-paste')?.addEventListener('click', async () => {
      try {
        const text = await navigator.clipboard.readText();
        if (!text || !text.trim()) {
          toast(t('toast.clipboard_empty'), 'warn');
          return;
        }
        const inp = $('input-smart-import');
        if (inp) {
          inp.value = text.trim();
          inp.focus();
          updateSmartImportPreview();
        }
      } catch {
        toast(t('toast.paste_fail'), 'err');
      }
    });

    // Unified Smart Import (auto-detects Subscriptions, Config links, JSON, or Mixed)
    $('form-smart-import')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const inp = $('input-smart-import');
      const raw = inp?.value.trim() || '';
      if (!raw) return;
      const btn = $('btn-smart-add');
      if (btn) btn.disabled = true;
      try {
        const subName = $('input-smart-sub-name')?.value.trim() || '';
        const res = await api('POST', '/api/import/smart', { raw, subName });
        if (inp) inp.value = '';
        if ($('input-smart-sub-name')) $('input-smart-sub-name').value = '';
        updateSmartImportPreview();
        await refreshStatus();

        if (res.subCount > 0 && res.configCount > 0) {
          toast(t('toast.smart_imported_mixed', {
            subs: res.subCount,
            subNodes: res.subNodeCount || 0,
            configs: res.configCount,
          }));
        } else if (res.subCount > 0) {
          toast(t('toast.sub_added', { count: res.subNodeCount || 0 }));
        } else {
          toast(t('toast.configs_added', { count: res.configCount || 0 }));
        }
        if (res.warnings?.length) {
          toast(res.warnings[0], 'warn');
        }
        const addedIds = (res.configIds || []).filter(Boolean);
        if (addedIds.length > 0) {
          void runHealthTest({ configIds: addedIds, showDoneToast: false });
        }
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    $('btn-refresh-all-subs').addEventListener('click', async () => {
      const btn = $('btn-refresh-all-subs');
      btn.disabled = true;
      try {
        const res = await api('POST', '/api/subscriptions/refresh-all');
        await refreshStatus();
        toast(t('toast.subs_refreshed', { count: res.updated || 0 }));
        const untestedIds = (ctx.state.snapshot?.configs || [])
          .filter((c) => c.enabled && !c.lastHealth)
          .map((c) => c.id);
        if (untestedIds.length > 0) {
          void runHealthTest({ configIds: untestedIds, showDoneToast: false });
        }
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });

    $('subs-tbody').addEventListener('change', async (e) => {
      if (!e.target.classList.contains('sub-toggle')) return;
      try {
        await api('PATCH', `/api/subscriptions/${encodeURIComponent(e.target.dataset.id)}`, {
          enabled: e.target.checked,
        });
        await refreshStatus();
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    $('subs-tbody').addEventListener('click', async (e) => {
      const jumpBtn = e.target.closest('.sub-nodes-jump');
      if (jumpBtn) {
        const subId = jumpBtn.dataset.id;
        if (!subId) return;
        collapsedGroups.delete(subId);
        const hasNodesInSub = (ctx.state.snapshot?.configs || []).some((c) => c.subscriptionId === subId);
        const existingGroup = document.querySelector(`#configs-tbody tr.cfg-group-row[data-group="${CSS.escape(subId)}"]`);
        if (hasNodesInSub && !existingGroup && (configSearch || configCountryFilter || configFavoritesOnly)) {
          configSearch = '';
          configCountryFilter = '';
          configFavoritesOnly = false;
          if ($('input-config-search')) $('input-config-search').value = '';
          if ($('select-config-country-filter')) $('select-config-country-filter').value = '';
        }
        render(ctx.state.snapshot);
        requestAnimationFrame(() => {
          const targetRow = document.querySelector(`#configs-tbody tr.cfg-group-row[data-group="${CSS.escape(subId)}"]`) || $('configs-list-card');
          if (targetRow) {
            targetRow.scrollIntoView({ behavior: 'smooth', block: 'start' });
            if (targetRow.classList.contains('cfg-group-row')) {
              targetRow.classList.remove('is-jump-highlight');
              void targetRow.offsetWidth;
              targetRow.classList.add('is-jump-highlight');
              setTimeout(() => targetRow.classList.remove('is-jump-highlight'), 1600);
            }
          }
        });
        return;
      }
      const subCopyBtn = e.target.closest('.sub-copy');
      if (subCopyBtn) {
        const sub = (ctx.state.snapshot?.subscriptions || []).find((x) => x.id === subCopyBtn.dataset.id);
        if (sub?.url) {
          try {
            await navigator.clipboard.writeText(sub.url);
            toast(t('toast.copied', { label: sub.name || t('sub.copy_url') }));
          } catch {
            toast(t('toast.copy_fail'), 'err');
          }
        }
        return;
      }
      const subQrBtn = e.target.closest('.sub-qr');
      if (subQrBtn) {
        const subId = subQrBtn.dataset.id;
        try {
          const data = await api('GET', `/api/subscriptions/${encodeURIComponent(subId)}/qr`);
          $('qr-modal-title').textContent = `${t('modal.sub_qr_title')} — ${data.name || ''}`;
          renderSafeSVG($('qr-svg-wrap'), data.svg || '');
          $('qr-uri-box').value = data.url || '';
          if ($('btn-qr-copy-uri')) $('btn-qr-copy-uri').textContent = t('sub.copy_url');
          ctx.openModal('modal-config-qr');
        } catch (err) {
          toast(err.message, 'err');
        }
        return;
      }
      const editBtn = e.target.closest('.sub-edit');
      if (editBtn) {
        const sub = (ctx.state.snapshot?.subscriptions || []).find((x) => x.id === editBtn.dataset.id);
        if (!sub) return;
        $('edit-sub-id').value = sub.id;
        $('edit-sub-name').value = sub.name || '';
        $('edit-sub-url').value = sub.url || '';
        ctx.openModal('modal-edit-sub');
        setTimeout(() => $('edit-sub-url').focus(), 20);
        return;
      }
      const refBtn = e.target.closest('.sub-refresh');
      if (refBtn) {
        refBtn.disabled = true;
        const subId = refBtn.dataset.id;
        try {
          const sub = await api('POST', `/api/subscriptions/${encodeURIComponent(subId)}/refresh`);
          await refreshStatus();
          toast(t('toast.sub_refreshed', { count: sub.nodeCount || 0 }));
          const untestedIds = (ctx.state.snapshot?.configs || [])
            .filter((c) => c.subscriptionId === subId && c.enabled && !c.lastHealth)
            .map((c) => c.id);
          if (untestedIds.length > 0) {
            void runHealthTest({ configIds: untestedIds, showDoneToast: false });
          }
        } catch (err) {
          toast(err.message, 'err');
        } finally {
          refBtn.disabled = false;
        }
        return;
      }
      const delBtn = e.target.closest('.sub-del');
      if (delBtn) {
        const subId = delBtn.dataset.id;
        const snap = ctx.state.snapshot || {};
        const sub = (snap.subscriptions || []).find((x) => x.id === subId);
        const core = snap.coreStatus || {};
        const activeSubNode = core.active
          ? (snap.configs || []).find((x) => x.subscriptionId === subId && x.id === core.activeConfigId)
          : null;
        openDeleteConfirm({
          title: t('modal.confirm_del_sub_title'),
          message: t('modal.confirm_del_sub_body', {
            name: sub?.name || subId,
            count: sub?.nodeCount || 0,
          }),
          warning: activeSubNode
            ? t('modal.confirm_del_active_sub', { node: activeSubNode.name || core.activeConfigName || '' })
            : '',
          onConfirm: async () => {
            await api('DELETE', `/api/subscriptions/${encodeURIComponent(subId)}`);
            await refreshStatus();
            toast(t('toast.sub_deleted'));
          },
        });
      }
    });

    $('form-edit-sub').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('edit-sub-id').value;
      if (!id) return;
      const btn = e.target.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        const sub = await api('PATCH', `/api/subscriptions/${encodeURIComponent(id)}`, {
          name: $('edit-sub-name').value.trim(),
          url: $('edit-sub-url').value.trim(),
        });
        ctx.closeModal('modal-edit-sub');
        await refreshStatus();
        toast(t('toast.sub_updated', { count: sub.nodeCount || 0 }));
        const untestedIds = (ctx.state.snapshot?.configs || [])
          .filter((c) => c.subscriptionId === id && c.enabled && !c.lastHealth)
          .map((c) => c.id);
        if (untestedIds.length > 0) {
          void runHealthTest({ configIds: untestedIds, showDoneToast: false });
        }
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    $('input-config-search').addEventListener('input', ctx.debounce((e) => {
      configSearch = e.target.value;
      render(ctx.state.snapshot);
    }, 150));

    $('select-config-country-filter')?.addEventListener('change', (e) => {
      configCountryFilter = e.target.value;
      render(ctx.state.snapshot);
    });

    $('btn-config-fav-filter')?.addEventListener('click', () => {
      configFavoritesOnly = !configFavoritesOnly;
      render(ctx.state.snapshot);
    });

    const toggleSortColumn = (th) => {
      const key = th.dataset.sort;
      if (!key) return;
      if (configSort.key === key) {
        configSort.dir = configSort.dir === 'asc' ? 'desc' : 'asc';
      } else {
        configSort = { key, dir: 'asc' };
      }
      document.querySelectorAll('#configs-table th.th-sort').forEach((el) => {
        el.setAttribute('aria-sort', el === th ? (configSort.dir === 'asc' ? 'ascending' : 'descending') : 'none');
        const sp = el.querySelector('.sort-ind');
        if (sp) sp.textContent = el === th ? (configSort.dir === 'asc' ? '▲' : '▼') : '';
      });
      render(ctx.state.snapshot);
    };
    document.querySelectorAll('#configs-table th.th-sort').forEach((th) => {
      th.addEventListener('click', () => toggleSortColumn(th));
      th.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          toggleSortColumn(th);
        }
      });
    });

    $('btn-test-all-configs').addEventListener('click', () => {
      void runHealthTest({ configIds: null, showDoneToast: true });
    });

    $('btn-prune-configs')?.addEventListener('click', () => {
      const cfgs = ctx.state.snapshot?.configs || [];
      const deadCount = cfgs.filter((c) => c.lastHealth && !c.lastHealth.reachable).length;
      const geoCount = cfgs.filter((c) => c.lastHealth && c.lastHealth.geoBlocked).length;
      if ($('prune-summary-text')) {
        $('prune-summary-text').textContent = t('modal.prune_summary', { dead: deadCount, geo: geoCount });
      }
      ctx.openModal('modal-prune-configs');
    });

    $('btn-prune-confirm')?.addEventListener('click', async () => {
      const btn = $('btn-prune-confirm');
      const mode = $('select-prune-mode')?.value || 'disable';
      const includeGeoBlocked = !!$('chk-prune-geo')?.checked;
      btn.disabled = true;
      try {
        const res = await api('POST', '/api/configs/prune', { mode, includeGeoBlocked });
        ctx.closeModal('modal-prune-configs');
        await refreshStatus();
        if (res.affected > 0) {
          toast(t('toast.cfg_pruned', { count: res.affected }));
        } else {
          toast(t('toast.cfg_prune_none'), 'warn');
        }
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });

    $('form-edit-config')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = $('edit-cfg-id').value;
      const name = $('edit-cfg-name').value.trim();
      const rawUri = $('edit-cfg-uri').value.trim();
      if (!id || !rawUri) return;
      try {
        await api('PATCH', `/api/configs/${encodeURIComponent(id)}`, { name, rawUri });
        ctx.closeModal('modal-edit-config');
        await refreshStatus();
        toast(t('toast.cfg_updated'));
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    $('btn-qr-copy-uri')?.addEventListener('click', async () => {
      const uri = $('qr-uri-box')?.value || '';
      if (!uri) return;
      try {
        await navigator.clipboard.writeText(uri);
        toast(t('toast.copied', { label: t('cfg.btn_copy') }));
      } catch {
        toast(t('toast.copy_fail'), 'err');
      }
    });

    $('configs-tbody').addEventListener('change', async (e) => {
      if (!e.target.classList.contains('cfg-toggle')) return;
      try {
        await api('PATCH', `/api/configs/${encodeURIComponent(e.target.dataset.id)}`, {
          enabled: e.target.checked,
        });
        await refreshStatus();
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    const toggleGroupRow = (groupRow) => {
      const gk = groupRow.dataset.group;
      if (collapsedGroups.has(gk)) {
        collapsedGroups.delete(gk);
      } else {
        collapsedGroups.add(gk);
      }
      render(ctx.state.snapshot);
    };

    $('configs-tbody').addEventListener('keydown', (e) => {
      const groupRow = e.target.closest('.cfg-group-row');
      if (groupRow && (e.key === 'Enter' || e.key === ' ')) {
        e.preventDefault();
        toggleGroupRow(groupRow);
      }
    });

    $('configs-tbody').addEventListener('click', async (e) => {
      const moreBtn = e.target.closest('.cfg-group-more');
      if (moreBtn) {
        const gk = moreBtn.dataset.group;
        const cur = groupShowLimits.get(gk) || DEFAULT_GROUP_LIMIT;
        groupShowLimits.set(gk, cur + 200);
        render(ctx.state.snapshot);
        return;
      }
      const groupRow = e.target.closest('.cfg-group-row');
      if (groupRow) {
        toggleGroupRow(groupRow);
        return;
      }

      const favBtn = e.target.closest('.cfg-fav-btn');
      if (favBtn) {
        const id = favBtn.dataset.id;
        const nextFav = favBtn.dataset.fav !== '1';
        favBtn.disabled = true;
        try {
          await api('PATCH', `/api/configs/${encodeURIComponent(id)}`, { favorite: nextFav });
          const snapList = ctx.state.snapshot?.configs || [];
          const found = snapList.find((x) => x.id === id);
          if (found) found.favorite = nextFav;
          render(ctx.state.snapshot);
          await refreshStatus();
          toast(t(nextFav ? 'toast.fav_added' : 'toast.fav_removed'));
        } catch (err) {
          toast(err.message, 'err');
        } finally {
          favBtn.disabled = false;
        }
        return;
      }

      const testBtn = e.target.closest('.cfg-test');
      if (testBtn) {
        const id = testBtn.dataset.id;
        testingIds.add(id);
        render(ctx.state.snapshot);
        try {
          if (blockedCountriesDirty) {
            await syncCoreSettingsFromUI();
          }
          const targetUrl = $('input-healthcheck-url').value.trim();
          const res = await api('POST', `/api/configs/${encodeURIComponent(id)}/test`, { targetUrl });
          await refreshStatus();
          if (res.reachable && !res.geoBlocked) {
            toast(t('toast.cfg_healthy', { country: res.countryCode || '', ms: res.latencyMs }));
          } else {
            toast(res.geoReason || res.error || t('common.failed'), 'err');
          }
        } catch (err) {
          toast(err.message, 'err');
        } finally {
          testingIds.delete(id);
          render(ctx.state.snapshot);
        }
        return;
      }

      const useBtn = e.target.closest('.cfg-use');
      if (useBtn) {
        const id = useBtn.dataset.id;
        try {
          coreSyncSeq++;
          coreSettingsDirty = false;
          const snap = await api('POST', '/api/core/select', { mode: 'manual', configId: id });
          ctx.applySnapshot(snap, true);
          toast(t('toast.node_selected', { name: snap?.coreStatus?.activeConfigName || '' }));
        } catch (err) {
          toast(err.message, 'err');
        }
        return;
      }

      const copyBtn = e.target.closest('.cfg-copy');
      if (copyBtn) {
        const id = copyBtn.dataset.id;
        const cfg = (ctx.state.snapshot?.configs || []).find((x) => x.id === id);
        if (cfg?.rawUri) {
          try {
            await navigator.clipboard.writeText(cfg.rawUri);
            toast(t('toast.copied', { label: cfg.name || t('cfg.btn_copy') }));
          } catch {
            toast(t('toast.copy_fail'), 'err');
          }
        }
        return;
      }

      const qrBtn = e.target.closest('.cfg-qr');
      if (qrBtn) {
        const id = qrBtn.dataset.id;
        try {
          const data = await api('GET', `/api/configs/${encodeURIComponent(id)}/qr`);
          $('qr-modal-title').textContent = `${t('modal.qr_title')} — ${data.name || ''}`;
          renderSafeSVG($('qr-svg-wrap'), data.svg || '');
          $('qr-uri-box').value = data.rawUri || '';
          if ($('btn-qr-copy-uri')) $('btn-qr-copy-uri').textContent = t('cfg.btn_copy');
          ctx.openModal('modal-config-qr');
        } catch (err) {
          toast(err.message, 'err');
        }
        return;
      }

      const editBtn = e.target.closest('.cfg-edit');
      if (editBtn) {
        const id = editBtn.dataset.id;
        const cfg = (ctx.state.snapshot?.configs || []).find((x) => x.id === id);
        if (cfg) {
          $('edit-cfg-id').value = cfg.id;
          $('edit-cfg-name').value = cfg.name || '';
          $('edit-cfg-uri').value = cfg.rawUri || '';
          ctx.openModal('modal-edit-config');
        }
        return;
      }

      const delBtn = e.target.closest('.cfg-del');
      if (delBtn) {
        const cfgId = delBtn.dataset.id;
        const snap = ctx.state.snapshot || {};
        const cfg = (snap.configs || []).find((x) => x.id === cfgId);
        const core = snap.coreStatus || {};
        const isActiveCfg = !!(core.active && core.activeConfigId === cfgId);
        openDeleteConfirm({
          title: t('modal.confirm_del_cfg_title'),
          message: t('modal.confirm_del_cfg_body', {
            name: cfg?.name || cfg?.server || cfgId,
          }),
          warning: isActiveCfg ? t('modal.confirm_del_active_cfg') : '',
          onConfirm: async () => {
            await api('DELETE', `/api/configs/${encodeURIComponent(cfgId)}`);
            await refreshStatus();
            toast(t('toast.config_deleted'));
          },
        });
      }
    });

    $('btn-scroll-to-nodes')?.addEventListener('click', () => {
      const card = $('configs-list-card') || $('configs-table');
      if (card) {
        card.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
      $('btn-scroll-to-nodes')?.classList.add('is-hidden');
    });

    window.addEventListener('scroll', updateScrollNodesFab, { passive: true });
    window.addEventListener('resize', updateScrollNodesFab, { passive: true });

    $('btn-confirm-delete-ok').addEventListener('click', async () => {
      if (!pendingDeleteAction) return;
      const btn = $('btn-confirm-delete-ok');
      btn.disabled = true;
      try {
        await pendingDeleteAction();
        pendingDeleteAction = null;
        ctx.closeModal('modal-confirm-delete');
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function executeHealthTest({ configIds = null, showDoneToast = true, silentErrors = false } = {}) {
    if (!ctx) return;
    const { $, api, apiStream, toast, refreshStatus } = ctx;
    const hasSubset = Array.isArray(configIds) && configIds.length > 0;
    if (Array.isArray(configIds) && configIds.length === 0) return;
    if (!hasSubset && testingAll) return;

    if (blockedCountriesDirty) {
      await syncCoreSettingsFromUI();
    }

    const targetIds = hasSubset
      ? configIds.filter(Boolean)
      : (ctx.state.snapshot?.configs || []).filter((c) => c.enabled).map((c) => c.id);
    if (targetIds.length === 0) return;

    const btn = $('btn-test-all-configs');
    for (const id of targetIds) testingIds.add(id);
    if (!hasSubset) testingAll = true;
    if (btn) btn.disabled = true;
    render(ctx.state.snapshot);

    const cfgIndexMap = new Map();
    const snapConfigs = ctx.state.snapshot?.configs;
    if (Array.isArray(snapConfigs)) {
      for (let i = 0; i < snapConfigs.length; i++) {
        cfgIndexMap.set(snapConfigs[i].id, i);
      }
    }

    const pendingRowPatches = new Map();
    let patchRaf = 0;
    const flushRowPatches = () => {
      patchRaf = 0;
      const cfgBody = $('configs-tbody');
      if (!cfgBody) {
        pendingRowPatches.clear();
        return;
      }
      for (const [cfgId, cfgObj] of pendingRowPatches.entries()) {
        const row = cfgBody.querySelector(`tr[data-cfg-row-id="${CSS.escape(cfgId)}"]`);
        if (!row) continue;
        const healthCell = row.querySelector('.cfg-health-cell');
        if (healthCell) healthCell.innerHTML = renderHealthBadge(cfgObj, false);
        const flagSlot = row.querySelector('.cfg-flag-slot');
        if (flagSlot) flagSlot.innerHTML = renderCountryFlagSVG(cfgObj.lastHealth?.countryCode);
      }
      pendingRowPatches.clear();
    };

    const applyStreamResult = (res) => {
      if (!res || !res.configId) return;
      testingIds.delete(res.configId);
      streamedHealth.set(res.configId, res);
      const list = ctx.state.snapshot?.configs;
      if (Array.isArray(list)) {
        const idx = cfgIndexMap.get(res.configId);
        if (idx !== undefined && list[idx]?.id === res.configId) {
          list[idx] = { ...list[idx], lastHealth: res };
          pendingRowPatches.set(res.configId, list[idx]);
          if (!patchRaf) patchRaf = requestAnimationFrame(flushRowPatches);
        }
      }
    };

    try {
      const targetUrl = $('input-healthcheck-url').value.trim();
      const payload = hasSubset ? { targetUrl, configIds: targetIds } : { targetUrl };
      if (typeof apiStream === 'function') {
        await apiStream('POST', '/api/configs/test-all/stream', payload, applyStreamResult);
      } else {
        await api('POST', '/api/configs/test-all', payload);
      }
      lastConfigsRenderSig = '';
      await refreshStatus();
      if (showDoneToast) toast(t('toast.test_all_done'));
    } catch (err) {
      if (!silentErrors) toast(err.message, 'err');
    } finally {
      if (patchRaf) {
        cancelAnimationFrame(patchRaf);
        patchRaf = 0;
      }
      pendingRowPatches.clear();
      for (const id of targetIds) {
        testingIds.delete(id);
        streamedHealth.delete(id);
      }
      if (!hasSubset) testingAll = false;
      if (btn) btn.disabled = testingAll;
      lastConfigsRenderSig = '';
      render(ctx.state.snapshot);
    }
  }

  async function runStartupSync() {
    if (!ctx || startupSyncDone) return;
    startupSyncDone = true;
    const { api, refreshStatus, state } = ctx;
    const snap = state.snapshot || {};
    const subs = snap.subscriptions || [];
    const intervalMs = Math.max(30, Number(snap.subAutoUpdateMinutes) || 360) * 60 * 1000;
    const nowMs = Date.now();

    // Only auto-refresh subscriptions that have never been updated or are past the user's interval.
    const staleSubs = subs.filter((s) => {
      if (!s.enabled) return false;
      if (!s.lastUpdatedAt || s.lastUpdatedAt.startsWith('0001')) return true;
      const tMs = new Date(s.lastUpdatedAt).getTime();
      return Number.isNaN(tMs) || nowMs - tMs >= intervalMs;
    });
    if (staleSubs.length > 0 && snap.subAutoUpdateEnabled !== false) {
      try {
        await Promise.allSettled(
          staleSubs.map((s) => api('POST', `/api/subscriptions/${encodeURIComponent(s.id)}/refresh`))
        );
        await refreshStatus();
      } catch {
        // Ignore transient offline/timeout errors on boot
      }
    }

    // Only probe enabled configs that are untested or last tested > 30 minutes ago.
    const staleThresholdMs = 30 * 60 * 1000;
    const configs = state.snapshot?.configs || [];
    const staleConfigIds = configs
      .filter((c) => {
        if (!c.enabled) return false;
        const testedAt = c.lastHealth?.testedAt;
        if (!testedAt || testedAt.startsWith('0001')) return true;
        const tMs = new Date(testedAt).getTime();
        return Number.isNaN(tMs) || nowMs - tMs >= staleThresholdMs;
      })
      .map((c) => c.id);
    if (staleConfigIds.length > 0) {
      await executeHealthTest({ configIds: staleConfigIds, showDoneToast: false, silentErrors: true });
    }
  }

  function openDeleteConfirm({ title, message, warning, confirmLabel, onConfirm }) {
    if (!ctx) return;
    const { $ } = ctx;
    $('confirm-delete-title').textContent = title;
    $('confirm-delete-body').textContent = message;
    const okBtn = $('btn-confirm-delete-ok');
    if (okBtn) okBtn.textContent = confirmLabel || t('modal.confirm_del_btn');
    const warnEl = $('confirm-delete-warn');
    if (warnEl) {
      if (warning) {
        warnEl.textContent = warning;
        warnEl.classList.remove('hidden');
      } else {
        warnEl.textContent = '';
        warnEl.classList.add('hidden');
      }
    }
    pendingDeleteAction = onConfirm;
    ctx.openModal('modal-confirm-delete');
  }

  function looksLikeSubURL(line) {
    if (!/^https?:\/\//i.test(line)) return false;
    try {
      const u = new URL(line);
      if (!u.hostname) return false;
      const hasPath = u.pathname && u.pathname !== '/';
      const hasQuery = !!u.search;
      if (!hasPath && !hasQuery && (u.username || u.password || u.port)) return false;
      return true;
    } catch {
      return false;
    }
  }

  function classifySmartInput(raw) {
    const cleaned = String(raw || '').trim();
    if (!cleaned) return { kind: 'empty', subCount: 0, cfgCount: 0 };
    if (cleaned.startsWith('{') || cleaned.startsWith('[')) {
      return { kind: 'json', subCount: 0, cfgCount: 1 };
    }
    const lines = cleaned.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    let subCount = 0;
    let cfgCount = 0;
    for (const line of lines) {
      if (looksLikeSubURL(line)) subCount++;
      else cfgCount++;
    }
    if (subCount > 0 && cfgCount > 0) return { kind: 'mixed', subCount, cfgCount };
    if (subCount > 0) return { kind: 'sub', subCount, cfgCount: 0 };
    return { kind: 'cfg', subCount: 0, cfgCount: Math.max(1, cfgCount) };
  }

  function updateSmartImportPreview() {
    if (!ctx) return;
    const { $ } = ctx;
    const inp = $('input-smart-import');
    const badge = $('smart-detect-badge');
    const nameWrap = $('smart-sub-name-wrap');
    const hintEl = $('smart-import-hint');
    const addBtn = $('btn-smart-add');
    if (!inp || !badge || !addBtn) return;

    const info = classifySmartInput(inp.value);
    if (info.kind === 'empty') {
      badge.className = 'pill pill-muted smart-detect-pill';
      badge.textContent = t('import.detect_idle');
      nameWrap?.classList.add('hidden');
      hintEl?.classList.remove('hidden');
      addBtn.textContent = t('import.add_btn');
    } else if (info.kind === 'sub') {
      badge.className = 'pill pill-info smart-detect-pill';
      badge.textContent = info.subCount === 1
        ? t('import.detect_sub_one')
        : t('import.detect_sub_many', { count: info.subCount });
      nameWrap?.classList.toggle('hidden', info.subCount !== 1);
      hintEl?.classList.toggle('hidden', info.subCount === 1);
      addBtn.textContent = t('import.add_sub_btn');
    } else if (info.kind === 'json') {
      badge.className = 'pill pill-ok smart-detect-pill';
      badge.textContent = t('import.detect_json');
      nameWrap?.classList.add('hidden');
      hintEl?.classList.remove('hidden');
      addBtn.textContent = t('cfg.add_btn');
    } else if (info.kind === 'mixed') {
      badge.className = 'pill pill-mixed smart-detect-pill';
      badge.textContent = t('import.detect_mixed', { subs: info.subCount, configs: info.cfgCount });
      nameWrap?.classList.toggle('hidden', info.subCount !== 1);
      hintEl?.classList.toggle('hidden', info.subCount === 1);
      addBtn.textContent = t('import.add_mixed_btn');
    } else {
      badge.className = 'pill pill-ok smart-detect-pill';
      badge.textContent = info.cfgCount === 1
        ? t('import.detect_cfg_one')
        : t('import.detect_cfg_many', { count: info.cfgCount });
      nameWrap?.classList.add('hidden');
      hintEl?.classList.remove('hidden');
      addBtn.textContent = t('cfg.add_btn');
    }
  }

  function updateScrollNodesFab() {
    if (!ctx) return;
    const fab = ctx.$('btn-scroll-to-nodes');
    if (!fab) return;
    const configsPanel = document.querySelector('.nav-panel[data-panel="configs"]');
    const isConfigsTab = !!configsPanel && configsPanel.classList.contains('active');
    const hasNodes = (ctx.state.snapshot?.configs || []).length > 0;
    if (!isConfigsTab || !hasNodes) {
      fab.classList.add('is-hidden');
      return;
    }
    const scrollY = window.scrollY || document.documentElement.scrollTop || 0;
    const target = ctx.$('configs-table') || ctx.$('configs-list-card');
    if (!target) {
      fab.classList.add('is-hidden');
      return;
    }
    const rect = target.getBoundingClientRect();
    const shouldShow = scrollY <= 24 && rect.top > window.innerHeight - 110;
    fab.classList.toggle('is-hidden', !shouldShow);
  }

  return {
    init(sharedCtx) {
      ctx = sharedCtx;
      bindEvents();
      if (!coreUptimeTimer) {
        coreUptimeTimer = setInterval(updateUptimeBadge, 1000);
      }
    },
    render,
    runStartupSync,
    updateScrollNodesFab,
    openConfirm: openDeleteConfirm,
  };
})();
