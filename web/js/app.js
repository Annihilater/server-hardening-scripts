import {
  createPermanentScript,
  createTempScript,
  deletePermanentScript,
  fetchCatalog,
  fetchPreview,
  getAdminToken,
  getPermanentDetail,
  listPermanentScripts,
  setAdminToken,
  updatePermanentScript,
  verifyAdminToken
} from './api.js';
import { computeLineDiff } from './diff.js';
import { buildHighlightedLine, extractPhaseAnchors } from './highlight.js';
import { parseSshKeysAsync } from './ssh-key.js';

const DRAFT_KEY = 'bastion_draft_v1';
const THEME_KEY = 'bastion_theme';
const MODE_KEY = 'bastion_mode';

const THEME_LABELS = {
  bastion: '工业驾驶舱',
  rootforge: '瑞士建筑',
  kestrel: '安全控制台'
};

const CHECK_SVG = '<svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8.5l3.2 3.2L13 4.8"/></svg>';
const ICON_OK = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.8"/></svg>';
const ICON_WARN = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l9 16H3z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>';
const ICON_LOCK_OPEN = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.4-2"/></svg>';
const ICON_LOCK_CLOSED = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';

const state = {
  catalog: null,
  moduleMap: new Map(),
  theme: 'bastion',
  modePref: 'system',
  view: 'workbench',
  debianTarget: '12',
  inspectorTab: 'script',
  adminUnlocked: false,
  selected: new Set(),
  options: null,
  sshKeysRaw: '',
  sshKeyHasError: false,
  burnAfterRead: false,
  cmdMode: 'quick',
  tempDispatch: null,
  ttlInterval: null,
  lastPreview: null,
  vaultItems: [],
  editingSlug: null,
  editingVersion: null,
  diffTarget: null
};

const darkMq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
let toastTimer = null;
let previewDebounceTimer = null;

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
}

function copyText(text, msg) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => showToast(msg)).catch(() => fallbackCopy(text, msg));
  } else {
    fallbackCopy(text, msg);
  }
}

function fallbackCopy(text, msg) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand('copy');
    showToast(msg);
  } catch {
    showToast('请手动复制内容');
  }
  document.body.removeChild(ta);
}

/* ==========================================================================
   THEME & APPEARANCE MODE (3 Built-In Styles x Light/Dark/System)
   ========================================================================== */
function resolvedMode() {
  if (state.modePref === 'system') {
    return darkMq && darkMq.matches ? 'dark' : 'light';
  }
  return state.modePref;
}

function applyTheme(themeKey, persist = true) {
  if (!THEME_LABELS[themeKey]) return;
  state.theme = themeKey;
  document.documentElement.setAttribute('data-theme', themeKey);
  document.querySelectorAll('#themePicker button').forEach(b => {
    b.setAttribute('aria-pressed', String(b.dataset.themeVal === themeKey));
  });
  if (persist) {
    try { localStorage.setItem(THEME_KEY, themeKey); } catch {}
  }
}

function applyMode(modePref, persist = true) {
  if (!['light', 'dark', 'system'].includes(modePref)) return;
  state.modePref = modePref;
  document.documentElement.setAttribute('data-mode', resolvedMode());
  document.querySelectorAll('#modePicker button').forEach(b => {
    b.setAttribute('aria-pressed', String(b.dataset.modeVal === modePref));
  });
  if (persist) {
    try { localStorage.setItem(MODE_KEY, modePref); } catch {}
  }
}

function initThemeFromStorage() {
  let savedTheme = 'bastion';
  let savedMode = 'system';
  try {
    savedTheme = localStorage.getItem(THEME_KEY) || 'bastion';
    savedMode = localStorage.getItem(MODE_KEY) || 'system';
  } catch {}
  applyTheme(THEME_LABELS[savedTheme] ? savedTheme : 'bastion', false);
  applyMode(['light', 'dark', 'system'].includes(savedMode) ? savedMode : 'system', false);

  if (darkMq && darkMq.addEventListener) {
    darkMq.addEventListener('change', () => {
      if (state.modePref === 'system') applyMode('system', false);
    });
  }
}

/* ==========================================================================
   DRAFT PERSISTENCE & DEPENDENCY RESOLUTION
   ========================================================================== */
function currentConfigPayload() {
  const keys = state.sshKeysRaw
    .split(/\r?\n/)
    .map(s => s.trim())
    .filter(Boolean);
  return {
    schema_version: 1,
    modules: Array.from(state.selected),
    options: { ...state.options, ssh_public_keys: keys }
  };
}

function saveDraft() {
  try {
    localStorage.setItem(DRAFT_KEY, JSON.stringify({
      modules: Array.from(state.selected),
      options: state.options,
      sshKeysRaw: state.sshKeysRaw
    }));
  } catch {}
}

function loadDraftOrPreset() {
  try {
    const raw = localStorage.getItem(DRAFT_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed.modules)) {
        state.selected = new Set(parsed.modules.filter(id => state.moduleMap.has(id)));
      }
      if (parsed.options && typeof parsed.options === 'object') {
        state.options = { ...state.catalog.default_options, ...parsed.options };
      }
      if (typeof parsed.sshKeysRaw === 'string') {
        state.sshKeysRaw = parsed.sshKeysRaw;
      }
      return;
    }
  } catch {}

  const devbox = state.catalog.presets.find(p => p.id === 'devbox');
  state.selected = new Set(devbox ? devbox.modules : []);
  state.options = structuredClone(state.catalog.default_options);
  state.sshKeysRaw = '';
}

function resolveModulesClient() {
  const autoDeps = new Map();
  const visit = (id, rootName) => {
    const mod = state.moduleMap.get(id);
    if (!mod || !mod.deps) return;
    for (const dep of mod.deps) {
      if (!state.selected.has(dep)) {
        if (!autoDeps.has(dep)) autoDeps.set(dep, new Set());
        autoDeps.get(dep).add(rootName);
      }
      visit(dep, rootName);
    }
  };
  state.selected.forEach(id => {
    const mod = state.moduleMap.get(id);
    if (mod) visit(id, mod.name);
  });
  return { effective: new Set([...state.selected, ...autoDeps.keys()]), autoDeps };
}

/* ==========================================================================
   PIPELINE & CONTEXTUAL PARAMETER DRAWERS
   ========================================================================== */
function renderPresets() {
  const root = document.getElementById('presetSwitcher');
  root.textContent = '';
  const allPresets = [...state.catalog.presets, { id: 'clear', name: '清空', modules: [] }];
  allPresets.forEach(p => {
    const b = document.createElement('button');
    b.type = 'button';
    b.dataset.preset = p.id;
    b.textContent = p.name;
    b.setAttribute('aria-pressed', 'false');
    b.addEventListener('click', () => {
      state.selected = new Set(p.modules);
      document.querySelectorAll('#presetSwitcher button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      syncAll();
    });
    root.appendChild(b);
  });
}

const COMMON_TIMEZONES = [
  ['UTC', 'UTC · 协调世界时'],
  ['Asia/Shanghai', 'Asia/Shanghai · 中国标准时间 (UTC+8)'],
  ['Asia/Hong_Kong', 'Asia/Hong_Kong · 香港 (UTC+8)'],
  ['Asia/Taipei', 'Asia/Taipei · 台北 (UTC+8)'],
  ['Asia/Singapore', 'Asia/Singapore · 新加坡 (UTC+8)'],
  ['Asia/Tokyo', 'Asia/Tokyo · 东京 (UTC+9)'],
  ['Asia/Seoul', 'Asia/Seoul · 首尔 (UTC+9)'],
  ['America/Los_Angeles', 'America/Los_Angeles · 美西太平洋'],
  ['America/New_York', 'America/New_York · 美东时间'],
  ['Europe/London', 'Europe/London · 伦敦'],
  ['Europe/Berlin', 'Europe/Berlin · 柏林 / 法兰克福'],
  ['Europe/Amsterdam', 'Europe/Amsterdam · 阿姆斯特丹']
];

const REGION_LABELS = {
  Asia: '亚洲 (Asia)',
  America: '美洲 (America)',
  Europe: '欧洲 (Europe)',
  Pacific: '太平洋 (Pacific)',
  Australia: '澳洲 (Australia)',
  Africa: '非洲 (Africa)',
  Atlantic: '大西洋 (Atlantic)',
  Indian: '印度洋 (Indian)',
  Etc: '其他 (Etc)'
};

const ZSH_PLUGIN_META = [
  { id: 'zsh-autosuggestions', desc: '基于历史命令实时灰色补全' },
  { id: 'zsh-syntax-highlighting', desc: '命令语法高亮（自动排在 plugins 末尾）' }
];

let cachedTzGroups = null;
function getTimezoneGroups() {
  if (cachedTzGroups) return cachedTzGroups;
  const commonSet = new Set(COMMON_TIMEZONES.map(([tz]) => tz));
  const groups = [{ label: '常用服务器时区', options: COMMON_TIMEZONES }];

  let allTz = [];
  if (typeof Intl !== 'undefined' && typeof Intl.supportedValuesOf === 'function') {
    try {
      allTz = Intl.supportedValuesOf('timeZone');
    } catch {
      allTz = [];
    }
  }

  const byRegion = new Map();
  for (const tz of allTz) {
    if (commonSet.has(tz)) continue;
    const slash = tz.indexOf('/');
    const region = slash > 0 ? tz.slice(0, slash) : 'Etc';
    if (!REGION_LABELS[region]) continue;
    if (!byRegion.has(region)) byRegion.set(region, []);
    byRegion.get(region).push([tz, tz]);
  }

  Object.keys(REGION_LABELS).forEach(region => {
    const opts = byRegion.get(region);
    if (opts && opts.length > 0) {
      groups.push({ label: REGION_LABELS[region], options: opts });
    }
  });

  cachedTzGroups = groups;
  return groups;
}

function makeSwitchRow(label, checked, onToggle) {
  const row = document.createElement('div');
  row.className = 'switch-row' + (checked ? ' active' : '');
  const text = document.createElement('span');
  text.className = 'switch-text';
  text.textContent = label;

  const right = document.createElement('span');
  right.className = 'switch-right';
  const st = document.createElement('span');
  st.className = 'switch-state';
  st.textContent = checked ? '已开启' : '未开启';

  const sw = document.createElement('button');
  sw.type = 'button';
  sw.className = 'switch';
  sw.setAttribute('role', 'switch');
  sw.setAttribute('aria-checked', String(checked));
  sw.setAttribute('aria-label', label);

  const trigger = () => {
    onToggle(!checked);
    syncAll();
  };
  sw.addEventListener('click', e => {
    e.stopPropagation();
    trigger();
  });
  row.addEventListener('click', trigger);

  right.append(st, sw);
  row.append(text, right);
  return row;
}

function renderPipeline() {
  const root = document.getElementById('pipelineRoot');
  root.textContent = '';
  const { effective, autoDeps } = resolveModulesClient();
  document.getElementById('selectedCount').textContent = String(effective.size);
  document.getElementById('targetNote').textContent = `预检目标 Debian ${state.debianTarget}`;

  for (const phase of state.catalog.phases) {
    const mods = state.catalog.modules.filter(m => m.phase === phase.num);
    const activeCount = mods.filter(m => effective.has(m.id)).length;

    const block = document.createElement('section');
    block.className = 'phase-block' + (activeCount > 0 ? ' has-active' : '');
    block.id = phase.id;

    const node = document.createElement('div');
    node.className = 'phase-node';
    node.textContent = String(phase.num);
    block.appendChild(node);

    const head = document.createElement('div');
    head.className = 'phase-head';

    const titleWrap = document.createElement('div');
    titleWrap.className = 'phase-title-wrap';
    const h2 = document.createElement('h2');
    h2.className = 'phase-title';
    h2.textContent = phase.title;
    const desc = document.createElement('span');
    desc.className = 'phase-desc';
    desc.textContent = phase.desc;
    titleWrap.append(h2, desc);

    const allChecked = mods.every(m => state.selected.has(m.id));
    const toggleBtn = document.createElement('button');
    toggleBtn.type = 'button';
    toggleBtn.className = 'phase-toggle-all';
    toggleBtn.textContent = allChecked ? '取消本组' : '全选本组';
    toggleBtn.addEventListener('click', () => {
      if (allChecked) mods.forEach(m => state.selected.delete(m.id));
      else mods.forEach(m => state.selected.add(m.id));
      syncAll();
    });

    head.append(titleWrap, toggleBtn);
    block.appendChild(head);

    const grid = document.createElement('div');
    grid.className = 'module-grid' + (phase.compact ? ' compact-grid' : '');

    for (const mod of mods) {
      const isManual = state.selected.has(mod.id);
      const depParents = autoDeps.get(mod.id);
      const isAuto = !isManual && Boolean(depParents);

      const tile = document.createElement('button');
      tile.type = 'button';
      tile.className = 'mod-tile' + (isManual || isAuto ? ' selected' : '') + (isAuto ? ' auto-dep' : '');
      tile.setAttribute('aria-pressed', String(isManual || isAuto));
      tile.addEventListener('click', () => {
        if (state.selected.has(mod.id)) state.selected.delete(mod.id);
        else state.selected.add(mod.id);
        syncAll();
      });

      const chk = document.createElement('span');
      chk.className = 'mod-check';
      if (isManual || isAuto) chk.innerHTML = CHECK_SVG;

      const body = document.createElement('div');
      body.className = 'mod-body';
      const name = document.createElement('div');
      name.className = 'mod-name';
      name.textContent = mod.name;
      const meta = document.createElement('div');
      meta.className = 'mod-meta';
      meta.textContent = mod.desc;
      body.append(name, meta);

      if (isAuto) {
        const dn = document.createElement('div');
        dn.className = 'mod-dep-note';
        dn.textContent = `由 ${Array.from(depParents).slice(0, 2).join('、')} 自动联动`;
        body.appendChild(dn);
      }
      if (mod.deb11_note && state.debianTarget === '11' && (isManual || isAuto)) {
        const wn = document.createElement('div');
        wn.className = 'mod-warn-note';
        wn.textContent = mod.deb11_note;
        body.appendChild(wn);
      }

      tile.append(chk, body);
      grid.appendChild(tile);
    }

    block.appendChild(grid);

    const drawer = buildPhaseParams(phase.num, effective);
    if (drawer) block.appendChild(drawer);

    root.appendChild(block);
  }
}

function buildPhaseParams(phaseNum, effective) {
  const o = state.options;
  const drawer = document.createElement('div');
  drawer.className = 'param-drawer';
  let hasContent = false;

  if (phaseNum === 1) {
    const items = [];
    if (effective.has('sys_update')) {
      items.push(() => {
        const f = document.createElement('div'); f.className = 'field';
        const l = document.createElement('label'); l.className = 'field-label'; l.textContent = '系统时区';
        const sel = document.createElement('select');
        sel.className = 'select mono';
        sel.setAttribute('aria-label', '选择系统时区');

        const noneOpt = document.createElement('option');
        noneOpt.value = '';
        noneOpt.textContent = '不修改系统时区';
        sel.appendChild(noneOpt);

        let foundCurrent = o.timezone === '';
        for (const group of getTimezoneGroups()) {
          const og = document.createElement('optgroup');
          og.label = group.label;
          for (const [val, txt] of group.options) {
            const opt = document.createElement('option');
            opt.value = val;
            opt.textContent = txt;
            if (val === o.timezone) foundCurrent = true;
            og.appendChild(opt);
          }
          sel.appendChild(og);
        }
        if (!foundCurrent && o.timezone) {
          const customOpt = document.createElement('option');
          customOpt.value = o.timezone;
          customOpt.textContent = `${o.timezone} (自定义)`;
          sel.insertBefore(customOpt, sel.children[1]);
        }
        sel.value = o.timezone || '';
        sel.addEventListener('change', e => {
          o.timezone = e.target.value;
          saveDraft();
          schedulePreview(true);
        });
        f.append(l, sel);
        return f;
      });
    }
    if (effective.has('swap_setup')) {
      items.push(() => {
        const f = document.createElement('div'); f.className = 'field';
        const l = document.createElement('span'); l.className = 'field-label'; l.textContent = 'Swap 容量';
        const seg = document.createElement('div'); seg.className = 'segmented';
        [1, 2, 4].forEach(gb => {
          const b = document.createElement('button'); b.type = 'button'; b.textContent = `${gb} GB`;
          b.setAttribute('aria-pressed', String(o.swap_size_gb === gb));
          b.addEventListener('click', () => { o.swap_size_gb = gb; syncAll(); });
          seg.appendChild(b);
        });
        f.append(l, seg); return f;
      });
    }
    if (effective.has('hostname_setup')) {
      items.push(() => {
        const f = document.createElement('div'); f.className = 'field';
        const l = document.createElement('label'); l.className = 'field-label'; l.textContent = '目标主机名';
        const inp = document.createElement('input');
        inp.className = 'input mono'; inp.value = o.hostname; inp.placeholder = 'debian-edge-01';
        inp.addEventListener('input', e => { o.hostname = e.target.value.trim(); saveDraft(); schedulePreview(); });
        f.append(l, inp); return f;
      });
    }
    if (items.length > 0) {
      hasContent = true;
      const row = document.createElement('div');
      row.className = 'param-row' + (items.length === 3 ? ' three-col' : '');
      items.forEach(fn => row.appendChild(fn()));
      drawer.appendChild(row);
    }
    if (effective.has('sysctl_hardening')) {
      hasContent = true;
      drawer.appendChild(makeSwitchRow('启用 TCP BBR 拥塞控制（fq + bbr，写入前自动校验内核模块）', o.enable_bbr, v => { o.enable_bbr = v; }));
    }
    if (effective.has('fail2ban')) {
      hasContent = true;
      const f2Row = document.createElement('div'); f2Row.className = 'param-row three-col';
      [
        ['maxretry', '最大重试次数', 'number', o.fail2ban_maxretry, v => { const n = parseInt(v, 10); if (n >= 1 && n <= 20) o.fail2ban_maxretry = n; }],
        ['findtime', '统计窗口', 'text', o.fail2ban_findtime, v => { o.fail2ban_findtime = v.trim(); }],
        ['bantime', '封禁时长', 'text', o.fail2ban_bantime, v => { o.fail2ban_bantime = v.trim(); }]
      ].forEach(([, label, type, val, setter]) => {
        const f = document.createElement('div'); f.className = 'field';
        const l = document.createElement('label'); l.className = 'field-label'; l.textContent = label;
        const inp = document.createElement('input'); inp.type = type; inp.className = 'input mono'; inp.value = String(val);
        inp.addEventListener('input', e => { setter(e.target.value); saveDraft(); schedulePreview(); });
        f.append(l, inp); f2Row.appendChild(f);
      });
      drawer.appendChild(f2Row);
    }
  }

  if (phaseNum === 3 && effective.has('oh_my_zsh')) {
    hasContent = true;
    drawer.appendChild(makeSwitchRow('将 root 默认登录 Shell 切换为 zsh（使用非交互 usermod -s）', o.set_default_shell_zsh, v => { o.set_default_shell_zsh = v; }));
    const plugRow = document.createElement('div'); plugRow.className = 'field';
    const lbl = document.createElement('span'); lbl.className = 'field-label';
    lbl.textContent = `白名单 Zsh 插件（已选 ${o.zsh_plugins.length}/${ZSH_PLUGIN_META.length}）`;
    const grid = document.createElement('div'); grid.className = 'plugin-grid';
    ZSH_PLUGIN_META.forEach(p => {
      const on = o.zsh_plugins.includes(p.id);
      const tile = document.createElement('button');
      tile.type = 'button';
      tile.className = 'plugin-tile';
      tile.setAttribute('aria-pressed', String(on));
      tile.addEventListener('click', () => {
        if (on) o.zsh_plugins = o.zsh_plugins.filter(x => x !== p.id);
        else o.zsh_plugins.push(p.id);
        syncAll();
      });

      const chk = document.createElement('span');
      chk.className = 'mod-check';
      if (on) chk.innerHTML = CHECK_SVG;

      const body = document.createElement('div');
      body.className = 'mod-body';
      const name = document.createElement('div');
      name.className = 'plugin-name';
      name.textContent = p.id;
      const desc = document.createElement('div');
      desc.className = 'plugin-desc';
      desc.textContent = p.desc;
      body.append(name, desc);

      tile.append(chk, body);
      grid.appendChild(tile);
    });
    plugRow.append(lbl, grid);
    drawer.appendChild(plugRow);
  }

  if (phaseNum === 4) {
    const row = document.createElement('div'); row.className = 'param-row';
    let count = 0;
    if (effective.has('nvm_node')) {
      hasContent = true; count++;
      const f = document.createElement('div'); f.className = 'field';
      const l = document.createElement('span'); l.className = 'field-label'; l.textContent = '默认 Node.js 版本';
      const seg = document.createElement('div'); seg.className = 'segmented';
      [['lts/*', 'LTS'], ['22', 'v22'], ['20', 'v20'], ['24', 'v24']].forEach(([val, txt]) => {
        const b = document.createElement('button'); b.type = 'button'; b.textContent = txt;
        b.setAttribute('aria-pressed', String(o.node_version === val));
        b.addEventListener('click', () => { o.node_version = val; syncAll(); });
        seg.appendChild(b);
      });
      f.append(l, seg); row.appendChild(f);
    }
    if (effective.has('conda_env')) {
      hasContent = true; count++;
      const f = document.createElement('div'); f.className = 'field';
      const l = document.createElement('span'); l.className = 'field-label'; l.textContent = 'Conda 发行版';
      const seg = document.createElement('div'); seg.className = 'segmented';
      [['miniforge', 'Miniforge (免商业 ToS)'], ['miniconda', 'Miniconda']].forEach(([val, txt]) => {
        const b = document.createElement('button'); b.type = 'button'; b.textContent = txt;
        b.setAttribute('aria-pressed', String(o.conda_distro === val));
        b.addEventListener('click', () => { o.conda_distro = val; syncAll(); });
        seg.appendChild(b);
      });
      f.append(l, seg); row.appendChild(f);
    }
    if (count > 0) drawer.appendChild(row);
    if (effective.has('docker')) {
      hasContent = true;
      drawer.appendChild(makeSwitchRow('限制 Docker 容器日志轮转（50m × 3，防小盘写满）', o.docker_log_rotation, v => { o.docker_log_rotation = v; }));
      if (effective.has('ufw_firewall')) {
        drawer.appendChild(makeSwitchRow('追加 DOCKER-USER 规则防止 Docker 绕过 UFW（自动识别默认网卡）', o.docker_ufw_hardening, v => { o.docker_ufw_hardening = v; }));
      }
    }
    if (effective.has('nvm_node')) {
      hasContent = true;
      drawer.appendChild(makeSwitchRow('启用 Corepack（支持 pnpm / yarn，兼容 Node 25+）', o.enable_corepack, v => { o.enable_corepack = v; }));
    }
    if (effective.has('python_sys')) {
      hasContent = true;
      drawer.appendChild(makeSwitchRow('额外安装 uv（Astral 高速 Python 工具链，适配 PEP 668）', o.install_uv, v => { o.install_uv = v; }));
    }
    if (effective.has('conda_env')) {
      hasContent = true;
      drawer.appendChild(makeSwitchRow('禁止登录自动激活 (base) 环境', !o.conda_auto_activate_base, v => { o.conda_auto_activate_base = !v; }));
    }
  }

  if (phaseNum === 5 && ['cli_herdr','cli_pi','cli_claude','cli_codex','cli_grok','cli_agy'].some(id => effective.has(id))) {
    hasContent = true;
    drawer.appendChild(makeSwitchRow('单工具安装失败时记录告警并继续（避免第三方网络抖动阻断 Phase 6 加固）', o.continue_on_cli_error, v => { o.continue_on_cli_error = v; }));
  }

  if (phaseNum === 6) {
    if (effective.has('ssh_hardening')) {
      hasContent = true;
      const row = document.createElement('div'); row.className = 'param-row';

      const fPort = document.createElement('div'); fPort.className = 'field';
      const lPort = document.createElement('label'); lPort.className = 'field-label'; lPort.textContent = 'SSH 端口（同步联动 UFW 与 Fail2ban）';
      const inpPort = document.createElement('input');
      inpPort.type = 'number'; inpPort.min = '1'; inpPort.max = '65535';
      inpPort.className = 'input mono'; inpPort.value = String(o.ssh_port);
      inpPort.addEventListener('input', e => {
        const n = parseInt(e.target.value, 10);
        if (n >= 1 && n <= 65535) { o.ssh_port = n; saveDraft(); schedulePreview(); }
      });
      fPort.append(lPort, inpPort);

      const fRight = document.createElement('div'); fRight.className = 'field';
      fRight.appendChild(makeSwitchRow('启用 SSH Keepalive (60s × 3 防断连)', o.ssh_keepalive, v => { o.ssh_keepalive = v; }));
      fRight.appendChild(makeSwitchRow('清理云镜像预置的 exit 142 阻断公钥行', o.strip_cloud_init_root_restriction, v => { o.strip_cloud_init_root_restriction = v; }));
      row.append(fPort, fRight);
      drawer.appendChild(row);

      const fKey = document.createElement('div'); fKey.className = 'field';
      const lKey = document.createElement('label'); lKey.className = 'field-label';
      lKey.textContent = '注入 root OpenSSH 公钥（可选，支持多行，实时计算 SHA-256 指纹）';
      const ta = document.createElement('textarea');
      ta.className = 'textarea';
      ta.placeholder = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... root@workstation';
      ta.value = state.sshKeysRaw;

      const keyList = document.createElement('div');
      keyList.className = 'key-list';
      const paintKeys = async () => {
        const parsed = await parseSshKeysAsync(state.sshKeysRaw);
        state.sshKeyHasError = parsed.some(k => k.status === 'err' || k.status === 'warn');
        ta.classList.toggle('invalid', state.sshKeyHasError);
        keyList.textContent = '';
        parsed.forEach(k => {
          const item = document.createElement('div');
          item.className = `key-item ${k.status}`;
          if (k.status === 'ok') {
            const left = document.createElement('span'); left.className = 'key-algo'; left.textContent = k.algo;
            const mid = document.createElement('span'); mid.className = 'key-fp'; mid.textContent = k.fingerprint;
            const right = document.createElement('span'); right.style.color = 'var(--text-muted)'; right.textContent = k.comment;
            item.append(left, mid, right);
          } else {
            item.textContent = k.message;
          }
          keyList.appendChild(item);
        });
      };
      paintKeys();
      ta.addEventListener('input', e => {
        state.sshKeysRaw = e.target.value;
        saveDraft();
        paintKeys().then(() => {
          if (!state.sshKeyHasError) schedulePreview();
        });
      });
      fKey.append(lKey, ta, keyList);
      drawer.appendChild(fKey);
    }

    if (effective.has('ufw_firewall')) {
      hasContent = true;
      const fUfw = document.createElement('div'); fUfw.className = 'field';
      const lUfw = document.createElement('span'); lUfw.className = 'field-label'; lUfw.textContent = 'UFW 额外放行端口（回车添加，支持 80/tcp 或 8000:8100/tcp）';
      const box = document.createElement('div'); box.className = 'port-box';

      o.ufw_extra_ports.forEach(p => {
        const pill = document.createElement('span'); pill.className = 'port-pill';
        const txt = document.createElement('span'); txt.textContent = p;
        const del = document.createElement('button'); del.type = 'button'; del.textContent = '×'; del.setAttribute('aria-label', `移除 ${p}`);
        del.addEventListener('click', () => {
          o.ufw_extra_ports = o.ufw_extra_ports.filter(x => x !== p);
          syncAll();
        });
        pill.append(txt, del);
        box.appendChild(pill);
      });

      const pinp = document.createElement('input');
      pinp.className = 'port-input';
      pinp.placeholder = '输入端口后按 Enter...';
      pinp.addEventListener('keydown', e => {
        if (e.key === 'Enter') {
          e.preventDefault();
          const val = pinp.value.trim().toLowerCase();
          const m = /^([1-9][0-9]{0,4})(?::([1-9][0-9]{0,4}))?\/(tcp|udp)$/.exec(val);
          if (!m) { showToast('格式需为 端口/tcp 或 起始:结束/udp'); return; }
          const p1 = Number(m[1]), p2 = m[2] ? Number(m[2]) : null;
          if (p1 > 65535 || (p2 !== null && (p2 > 65535 || p1 >= p2))) { showToast('端口范围无效'); return; }
          if (!o.ufw_extra_ports.includes(val)) { o.ufw_extra_ports.push(val); syncAll(); }
        }
      });
      box.appendChild(pinp);
      fUfw.append(lUfw, box);
      drawer.appendChild(fUfw);
      if (effective.has('ssh_hardening')) {
        drawer.appendChild(makeSwitchRow('更改 SSH 端口过渡期同时保留当前活跃旧端口（防立即断连）', o.ufw_keep_current_ssh_port, v => { o.ufw_keep_current_ssh_port = v; }));
      }
    }
  }

  return hasContent ? drawer : null;
}

/* ==========================================================================
   INSPECTOR RENDERING (AUTHORITATIVE RUST PREVIEW)
   ========================================================================== */
function schedulePreview(immediate = false) {
  clearTimeout(previewDebounceTimer);
  const run = async () => {
    const cfg = currentConfigPayload();
    document.getElementById('configJsonBox').value = JSON.stringify(cfg, null, 2);
    if (state.sshKeyHasError) return;

    try {
      const { data, stale } = await fetchPreview(cfg, state.debianTarget);
      if (stale) return;
      state.lastPreview = data;
      paintInspector(data);
    } catch (err) {
      if (err.name === 'AbortError') return;
      showToast(`预览校验失败: ${err.message}`);
    }
  };

  if (immediate) run();
  else previewDebounceTimer = setTimeout(run, 180);
}

function paintInspector(data) {
  const lines = data.script.split('\n');
  document.getElementById('statLines').textContent = `${data.line_count} 行`;
  document.getElementById('statSha').textContent = `sha256: ${data.sha256.slice(0, 10)}`;

  const anchors = extractPhaseAnchors(lines);
  const jumpRoot = document.getElementById('phaseJumpLinks');
  jumpRoot.textContent = '';
  Object.entries(anchors).forEach(([label, lineNo]) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = label;
    b.addEventListener('click', () => {
      const vp = document.getElementById('tabScript');
      const target = vp.children[lineNo - 1];
      if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    jumpRoot.appendChild(b);
  });

  const vp = document.getElementById('tabScript');
  const frag = document.createDocumentFragment();
  lines.forEach((line, idx) => {
    const row = document.createElement('div');
    row.className = 'code-line';
    const ln = document.createElement('span');
    ln.className = 'code-ln';
    ln.textContent = String(idx + 1);
    row.append(ln, buildHighlightedLine(line));
    frag.appendChild(row);
  });
  vp.textContent = '';
  vp.appendChild(frag);

  // Preflight panel
  const warnCount = data.preflight_checks.filter(c => c.level !== 'ok').length;
  document.getElementById('pfBadge').textContent = warnCount > 0 ? `(${warnCount})` : '';
  const pfRoot = document.getElementById('tabPreflight');
  pfRoot.textContent = '';
  const pfList = document.createElement('div');
  pfList.className = 'pf-list';
  data.preflight_checks.forEach(c => {
    const item = document.createElement('div');
    item.className = `pf-item ${c.level}`;
    const ico = document.createElement('span');
    ico.innerHTML = c.level === 'ok' ? ICON_OK : ICON_WARN;
    const wrap = document.createElement('div');
    const t = document.createElement('div'); t.className = 'pf-title'; t.textContent = c.title;
    const d = document.createElement('div'); d.className = 'pf-detail'; d.textContent = c.detail;
    wrap.append(t, d);
    item.append(ico.firstChild, wrap);
    pfList.appendChild(item);
  });
  pfRoot.appendChild(pfList);

  if (data.touched_files.length > 0) {
    const fBox = document.createElement('div');
    const fh = document.createElement('div'); fh.className = 'touched-head'; fh.textContent = `预计写入或修改的系统文件 (${data.touched_files.length})`;
    const fl = document.createElement('div'); fl.className = 'touched-files';
    data.touched_files.forEach(f => {
      const d = document.createElement('div');
      d.textContent = f;
      fl.appendChild(d);
    });
    fBox.append(fh, fl);
    pfRoot.appendChild(fBox);
  }
}

/* ==========================================================================
   DISPATCH: 5-MIN TEMP SCRIPT
   ========================================================================== */
function updateDispatchCommand() {
  if (!state.tempDispatch) return;
  const d = state.tempDispatch;
  const cmd = state.cmdMode === 'quick'
    ? d.command
    : state.cmdMode === 'verify'
      ? d.verify_command
      : d.inspect_command;
  document.getElementById('generatedCmdText').textContent = cmd;
}

async function handleGenerateTemp() {
  if (state.selected.size === 0) { showToast('请先至少勾选一个模块'); return; }
  if (state.sshKeyHasError) { showToast('请先修正 SSH 公钥错误'); return; }

  const btn = document.getElementById('genTempBtn');
  btn.disabled = true;
  try {
    const res = await createTempScript(currentConfigPayload(), state.burnAfterRead);
    state.tempDispatch = res;
    document.getElementById('dispatchResult').classList.remove('hidden');
    document.getElementById('tempShortPath').textContent = `/t/${res.slug}`;
    document.getElementById('tempBurnLabel').textContent = res.max_hits ? '· 单次即焚' : '· 5 分钟有效';
    document.getElementById('regenBtn').classList.add('hidden');
    updateDispatchCommand();

    if (state.ttlInterval) clearInterval(state.ttlInterval);
    const expMs = res.expires_at * 1000;
    const tick = () => {
      const rem = Math.max(0, Math.ceil((expMs - Date.now()) / 1000));
      const mm = String(Math.floor(rem / 60)).padStart(2, '0');
      const ss = String(rem % 60).padStart(2, '0');
      const clock = document.getElementById('ttlClock');
      const prog = document.getElementById('ttlProgress');
      prog.max = res.ttl_seconds;
      prog.value = rem;
      clock.classList.remove('warn', 'expired');
      prog.classList.remove('warn', 'expired');
      if (rem === 0) {
        clock.textContent = '已过期 (410)';
        clock.classList.add('expired');
        prog.classList.add('expired');
        document.getElementById('regenBtn').classList.remove('hidden');
        clearInterval(state.ttlInterval);
      } else {
        clock.textContent = `剩余 ${mm}:${ss}`;
        if (rem <= 60) { clock.classList.add('warn'); prog.classList.add('warn'); }
      }
    };
    tick();
    state.ttlInterval = setInterval(tick, 1000);
    showToast(`已生成 5 分钟临时短链 /t/${res.slug}`);
  } catch (err) {
    showToast(`生成失败: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
}

/* ==========================================================================
   ADMIN VAULT (PERMANENT SCRIPTS CRUD + TEMPLATE DRIFT DIFF)
   ========================================================================== */
function paintAdminState() {
  const btn = document.getElementById('adminToggle');
  btn.classList.toggle('unlocked', state.adminUnlocked);
  btn.innerHTML = `${state.adminUnlocked ? ICON_LOCK_OPEN : ICON_LOCK_CLOSED}<span id="adminLabel">${state.adminUnlocked ? '已解锁' : '管理员解锁'}</span>`;
  document.getElementById('vaultLockedBox').classList.toggle('hidden', state.adminUnlocked);
  document.getElementById('vaultTableWrap').classList.toggle('hidden', !state.adminUnlocked);
  document.getElementById('vaultCount').textContent = state.adminUnlocked ? `(${state.vaultItems.length})` : '';
}

async function refreshVault() {
  if (!state.adminUnlocked) {
    paintAdminState();
    return;
  }
  try {
    const res = await listPermanentScripts();
    state.vaultItems = res.items || [];
    paintAdminState();
    renderVaultTable();
  } catch (err) {
    if (err.status === 401) {
      setAdminToken('');
      state.adminUnlocked = false;
      paintAdminState();
      showToast('管理员口令已失效，请重新验证');
    } else {
      showToast(`加载长久库失败: ${err.message}`);
    }
  }
}

function formatUnix(ts) {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function renderVaultTable() {
  const q = document.getElementById('vaultSearch').value.trim().toLowerCase();
  const tbody = document.getElementById('vaultTableBody');
  tbody.textContent = '';

  const filtered = state.vaultItems.filter(v =>
    !q || v.slug.includes(q) || v.title.toLowerCase().includes(q) || v.description.toLowerCase().includes(q)
  );

  if (filtered.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.style.textAlign = 'center';
    td.style.color = 'var(--text-muted)';
    td.textContent = state.vaultItems.length === 0 ? '暂无长久脚本，可在构建台配好后点击「存为长久脚本」' : '未找到匹配的长久脚本';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach(item => {
    const tr = document.createElement('tr');
    if (!item.is_enabled) tr.style.opacity = '0.52';

    const td1 = document.createElement('td');
    const slug = document.createElement('div'); slug.className = 'slug-cell';
    slug.textContent = `/p/${item.slug}${item.access_mode === 'token' ? '?k=***' : ''}`;
    const desc = document.createElement('div'); desc.className = 'slug-desc';
    desc.textContent = item.description ? `${item.title} · ${item.description}` : item.title;
    td1.append(slug, desc);

    const td2 = document.createElement('td');
    const mCell = document.createElement('span');
    mCell.className = `status-cell ${item.render_mode}`;
    mCell.textContent = item.render_mode === 'dynamic' ? '动态模板' : '锁定快照';
    td2.appendChild(mCell);
    if (item.template_drifted) {
      const dCell = document.createElement('span');
      dCell.className = 'status-cell drift';
      dCell.style.marginLeft = '6px';
      dCell.textContent = '模板已更新';
      td2.appendChild(dCell);
    }

    const td3 = document.createElement('td');
    const aCell = document.createElement('span');
    aCell.className = `status-cell ${item.access_mode}`;
    aCell.textContent = item.access_mode === 'token' ? '令牌保护' : '公开只读';
    td3.appendChild(aCell);

    const td4 = document.createElement('td');
    td4.className = 'mono tabular';
    td4.textContent = String(item.hit_count);

    const td5 = document.createElement('td');
    td5.className = 'mono tabular';
    td5.style.color = 'var(--text-muted)';
    td5.textContent = formatUnix(item.updated_at);

    const td6 = document.createElement('td');
    const acts = document.createElement('div'); acts.className = 'row-actions';

    const btnCopy = document.createElement('button'); btnCopy.type = 'button'; btnCopy.className = 'action-link'; btnCopy.textContent = '复制命令';
    btnCopy.addEventListener('click', () => {
      const suffix = item.access_mode === 'token' ? '?k=<TOKEN>' : '';
      copyText(`curl -fsSL ${location.origin}/p/${item.slug}${suffix} | bash`, `已复制 /p/${item.slug} 命令`);
    });

    const btnLoad = document.createElement('button'); btnLoad.type = 'button'; btnLoad.className = 'action-link'; btnLoad.textContent = '载入编辑';
    btnLoad.addEventListener('click', async () => {
      try {
        const detail = await getPermanentDetail(item.slug);
        state.selected = new Set(detail.config.modules.filter(id => state.moduleMap.has(id)));
        state.options = { ...state.catalog.default_options, ...detail.config.options };
        state.sshKeysRaw = (detail.config.options.ssh_public_keys || []).join('\n');
        state.editingSlug = item.slug;
        state.editingVersion = detail.summary.version;
        switchView('workbench');
        syncAll(true);
        showToast(`已将 /p/${item.slug} 载入构建台`);
      } catch (err) {
        showToast(`加载失败: ${err.message}`);
      }
    });

    acts.append(btnCopy, btnLoad);

    if (item.template_drifted) {
      const btnDiff = document.createElement('button'); btnDiff.type = 'button'; btnDiff.className = 'action-link warn'; btnDiff.textContent = '对比差异';
      btnDiff.addEventListener('click', () => openDiffModal(item.slug));
      acts.appendChild(btnDiff);
    }

    const btnToggle = document.createElement('button'); btnToggle.type = 'button'; btnToggle.className = 'action-link';
    btnToggle.textContent = item.is_enabled ? '停用' : '启用';
    btnToggle.addEventListener('click', async () => {
      try {
        await updatePermanentScript(item.slug, { is_enabled: !item.is_enabled, expected_version: item.version });
        await refreshVault();
        showToast(`已${item.is_enabled ? '停用' : '启用'} /p/${item.slug}`);
      } catch (err) {
        showToast(`操作失败: ${err.message}`);
      }
    });

    const btnDel = document.createElement('button'); btnDel.type = 'button'; btnDel.className = 'action-link danger'; btnDel.textContent = '删除';
    btnDel.addEventListener('click', async () => {
      if (!window.confirm(`确认永久删除长久脚本 /p/${item.slug}？`)) return;
      try {
        await deletePermanentScript(item.slug);
        await refreshVault();
        showToast(`已删除 /p/${item.slug}`);
      } catch (err) {
        showToast(`删除失败: ${err.message}`);
      }
    });

    acts.append(btnToggle, btnDel);
    td6.appendChild(acts);
    tr.append(td1, td2, td3, td4, td5, td6);
    tbody.appendChild(tr);
  });
}

async function openDiffModal(slug) {
  try {
    const detail = await getPermanentDetail(slug);
    state.diffTarget = { slug, version: detail.summary.version };
    document.getElementById('diffModalTitle').textContent = `/p/${slug} 模板漂移对比`;
    const rows = computeLineDiff(detail.snapshot_script || '', detail.current_rendered_script || '');
    const vp = document.getElementById('diffViewport');
    vp.textContent = '';
    rows.forEach(r => {
      const div = document.createElement('div');
      div.className = `diff-line ${r.type}`;
      div.textContent = r.text;
      vp.appendChild(div);
    });
    document.getElementById('diffModal').classList.remove('hidden');
  } catch (err) {
    showToast(`读取差异失败: ${err.message}`);
  }
}

/* ==========================================================================
   COMMAND PALETTE (⌘K)
   ========================================================================== */
function renderCmdk() {
  const q = document.getElementById('cmdkInput').value.trim().toLowerCase();
  const list = document.getElementById('cmdkList');
  list.textContent = '';

  const entries = [];
  Object.entries(THEME_LABELS).forEach(([k, label]) => entries.push({
    label: `切换主题风格: ${label}`,
    sub: '即时生效并记住偏好',
    run: () => { applyTheme(k); showToast(`已切换主题: ${label}`); }
  }));
  [['light', '浅色模式'], ['dark', '深色模式'], ['system', '跟随系统外观']].forEach(([m, txt]) => entries.push({
    label: `切换外观: ${txt}`,
    sub: '原生双模适配',
    run: () => { applyMode(m); showToast(`已切换外观: ${txt}`); }
  }));
  state.catalog.modules.forEach(mod => entries.push({
    label: `${state.selected.has(mod.id) ? '取消勾选' : '勾选模块'}: ${mod.name}`,
    sub: `Phase ${mod.phase} · ${mod.desc}`,
    run: () => {
      if (state.selected.has(mod.id)) state.selected.delete(mod.id);
      else state.selected.add(mod.id);
      syncAll();
    }
  }));

  entries
    .filter(e => !q || e.label.toLowerCase().includes(q) || e.sub.toLowerCase().includes(q))
    .slice(0, 14)
    .forEach(e => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'cmdk-item';
      const l = document.createElement('span'); l.textContent = e.label;
      const r = document.createElement('span'); r.className = 'cmdk-sub'; r.textContent = e.sub;
      b.append(l, r);
      b.addEventListener('click', () => { e.run(); closeModal('cmdkModal'); });
      list.appendChild(b);
    });
}

/* ==========================================================================
   NAVIGATION, MODALS & BOOTSTRAP
   ========================================================================== */
function switchView(name) {
  state.view = name;
  document.getElementById('workbenchView').classList.toggle('hidden', name !== 'workbench');
  document.getElementById('vaultView').classList.toggle('hidden', name !== 'vault');
  document.getElementById('navWorkbench').setAttribute('aria-selected', String(name === 'workbench'));
  document.getElementById('navVault').setAttribute('aria-selected', String(name === 'vault'));
  if (name === 'vault') refreshVault();
}

function closeModal(id) { document.getElementById(id).classList.add('hidden'); }

function syncAll(immediatePreview = false) {
  saveDraft();
  renderPipeline();
  schedulePreview(immediatePreview);
}

function wireEvents() {
  // Appearance Popover
  const apBtn = document.getElementById('appearanceBtn');
  const apPop = document.getElementById('appearancePopover');
  apBtn.addEventListener('click', e => {
    e.stopPropagation();
    const open = apPop.classList.toggle('hidden');
    apBtn.setAttribute('aria-expanded', String(!open));
  });
  document.addEventListener('click', e => {
    if (!apPop.classList.contains('hidden') && !apPop.contains(e.target) && e.target !== apBtn) {
      apPop.classList.add('hidden');
      apBtn.setAttribute('aria-expanded', 'false');
    }
  });
  document.querySelectorAll('#themePicker button').forEach(b => {
    b.addEventListener('click', () => {
      applyTheme(b.dataset.themeVal);
      showToast(`已切换主题: ${THEME_LABELS[b.dataset.themeVal]}`);
    });
  });
  document.querySelectorAll('#modePicker button').forEach(b => {
    b.addEventListener('click', () => {
      applyMode(b.dataset.modeVal);
      const map = { light: '浅色模式', dark: '深色模式', system: '跟随系统' };
      showToast(`已切换外观: ${map[b.dataset.modeVal]}`);
    });
  });

  // Topbar view navigation
  document.getElementById('navWorkbench').addEventListener('click', () => switchView('workbench'));
  document.getElementById('navVault').addEventListener('click', () => switchView('vault'));
  document.getElementById('brandHome').addEventListener('click', e => { e.preventDefault(); switchView('workbench'); });

  // Debian version preflight toggle
  document.querySelectorAll('#debianSwitcher button').forEach(b => {
    b.addEventListener('click', () => {
      state.debianTarget = b.dataset.deb;
      document.querySelectorAll('#debianSwitcher button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      syncAll(true);
    });
  });

  // Inspector tabs
  document.querySelectorAll('.inspector-tabs button').forEach(b => {
    b.addEventListener('click', () => {
      state.inspectorTab = b.dataset.tab;
      document.querySelectorAll('.inspector-tabs button').forEach(x => x.setAttribute('aria-selected', String(x === b)));
      document.getElementById('tabScript').classList.toggle('hidden', state.inspectorTab !== 'script');
      document.getElementById('phaseJumpBar').classList.toggle('hidden', state.inspectorTab !== 'script');
      document.getElementById('tabPreflight').classList.toggle('hidden', state.inspectorTab !== 'preflight');
      document.getElementById('tabConfig').classList.toggle('hidden', state.inspectorTab !== 'config');
    });
  });

  document.getElementById('copyFullScript').addEventListener('click', () => {
    if (state.lastPreview) copyText(state.lastPreview.script, '已复制完整 Bash 脚本');
  });
  document.getElementById('downloadScript').addEventListener('click', () => {
    if (!state.lastPreview) return;
    const blob = new Blob([state.lastPreview.script], { type: 'text/x-shellscript' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'bastion-debian-bootstrap.sh';
    a.click();
    URL.revokeObjectURL(a.href);
  });

  document.getElementById('copyConfigBtn').addEventListener('click', () => {
    copyText(document.getElementById('configJsonBox').value, '已复制配置 JSON');
  });
  document.getElementById('applyConfigBtn').addEventListener('click', () => {
    try {
      const parsed = JSON.parse(document.getElementById('configJsonBox').value);
      if (Array.isArray(parsed.modules)) {
        state.selected = new Set(parsed.modules.filter(id => state.moduleMap.has(id)));
      }
      if (parsed.options && typeof parsed.options === 'object') {
        state.options = { ...state.catalog.default_options, ...parsed.options };
        state.sshKeysRaw = (parsed.options.ssh_public_keys || []).join('\n');
      }
      syncAll(true);
      showToast('已导入并应用配置 JSON');
    } catch {
      showToast('JSON 格式解析失败');
    }
  });

  // Dispatch controls
  const toggleBurn = () => {
    state.burnAfterRead = !state.burnAfterRead;
    document.getElementById('burnSwitch').setAttribute('aria-checked', String(state.burnAfterRead));
    document.getElementById('burnRow').classList.toggle('active', state.burnAfterRead);
    document.getElementById('burnState').textContent = state.burnAfterRead ? '已开启' : '未开启';
  };
  document.getElementById('burnSwitch').addEventListener('click', e => {
    e.stopPropagation();
    toggleBurn();
  });
  document.getElementById('burnRow').addEventListener('click', toggleBurn);
  document.getElementById('genTempBtn').addEventListener('click', handleGenerateTemp);
  document.getElementById('regenBtn').addEventListener('click', handleGenerateTemp);
  document.querySelectorAll('#cmdModeSwitcher button').forEach(b => {
    b.addEventListener('click', () => {
      state.cmdMode = b.dataset.cmdMode;
      document.querySelectorAll('#cmdModeSwitcher button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      updateDispatchCommand();
    });
  });
  document.getElementById('copyCmdBtn').addEventListener('click', () => {
    copyText(document.getElementById('generatedCmdText').textContent, '已复制服务器执行命令');
  });

  // Admin auth modal
  const openAdminModal = () => {
    if (state.adminUnlocked) {
      setAdminToken('');
      state.adminUnlocked = false;
      state.vaultItems = [];
      paintAdminState();
      showToast('已锁定管理员会话');
      return;
    }
    const inp = document.getElementById('adminTokenInput');
    inp.value = '';
    document.getElementById('adminModal').classList.remove('hidden');
    inp.focus();
  };
  document.getElementById('adminToggle').addEventListener('click', openAdminModal);
  document.getElementById('vaultUnlockCta').addEventListener('click', openAdminModal);

  const submitAdmin = async () => {
    const token = document.getElementById('adminTokenInput').value.trim();
    if (!token) { showToast('请输入管理员口令'); return; }
    try {
      await verifyAdminToken(token);
      setAdminToken(token);
      state.adminUnlocked = true;
      closeModal('adminModal');
      await refreshVault();
      showToast('管理员长久库已解锁');
    } catch (err) {
      showToast(`验证失败: ${err.message}`);
    }
  };
  document.getElementById('confirmAdminBtn').addEventListener('click', submitAdmin);
  document.getElementById('adminTokenInput').addEventListener('keydown', e => {
    if (e.key === 'Enter') submitAdmin();
  });

  // Save permanent modal
  let permMode = 'dynamic';
  let permAccess = 'public';
  document.querySelectorAll('#permModePick button').forEach(b => b.addEventListener('click', () => {
    permMode = b.dataset.val;
    document.querySelectorAll('#permModePick button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
  }));
  document.querySelectorAll('#permAccessPick button').forEach(b => b.addEventListener('click', () => {
    permAccess = b.dataset.val;
    document.querySelectorAll('#permAccessPick button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
  }));

  const openSavePerm = () => {
    if (!state.adminUnlocked) {
      openAdminModal();
      return;
    }
    if (state.selected.size === 0) { showToast('请先至少勾选一个模块'); return; }
    document.getElementById('permSlugInput').value = state.editingSlug || '';
    document.getElementById('permTitleInput').value = '';
    document.getElementById('permDescInput').value = '';
    document.getElementById('savePermModal').classList.remove('hidden');
    document.getElementById('permSlugInput').focus();
  };
  document.getElementById('openSavePermBtn').addEventListener('click', openSavePerm);
  document.getElementById('vaultNewBtn').addEventListener('click', openSavePerm);

  document.getElementById('confirmSavePermBtn').addEventListener('click', async () => {
    const slug = document.getElementById('permSlugInput').value.trim().toLowerCase();
    const title = document.getElementById('permTitleInput').value.trim();
    const description = document.getElementById('permDescInput').value.trim();
    if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(slug)) {
      showToast('Slug 格式无效（2-32 位小写字母、数字、-、_）');
      return;
    }
    const existing = state.vaultItems.find(v => v.slug === slug);
    try {
      let detail;
      if (existing) {
        detail = await updatePermanentScript(slug, {
          title: title || existing.title,
          description,
          render_mode: permMode,
          access_mode: permAccess,
          config: currentConfigPayload(),
          expected_version: existing.version
        });
      } else {
        detail = await createPermanentScript({
          slug,
          title: title || slug,
          description,
          render_mode: permMode,
          access_mode: permAccess,
          config: currentConfigPayload()
        });
      }
      closeModal('savePermModal');
      await refreshVault();
      switchView('vault');
      if (detail && detail.issued_access_token) {
        const cmd = `curl -fsSL "${location.origin}/p/${slug}?k=${detail.issued_access_token}" | bash`;
        document.getElementById('issuedTokenCmd').textContent = cmd;
        document.getElementById('tokenIssuedModal').classList.remove('hidden');
      } else {
        showToast(`已保存长久脚本 /p/${slug}`);
      }
    } catch (err) {
      showToast(`保存失败: ${err.message}`);
    }
  });

  document.getElementById('copyIssuedTokenBtn').addEventListener('click', () => {
    copyText(document.getElementById('issuedTokenCmd').textContent, '已复制带访问令牌的执行命令');
  });

  // Diff modal refresh
  document.getElementById('refreshSnapshotBtn').addEventListener('click', async () => {
    if (!state.diffTarget) return;
    try {
      await updatePermanentScript(state.diffTarget.slug, {
        refresh_snapshot: true,
        expected_version: state.diffTarget.version
      });
      closeModal('diffModal');
      await refreshVault();
      showToast(`已将 /p/${state.diffTarget.slug} 刷新为最新模板快照`);
    } catch (err) {
      showToast(`刷新失败: ${err.message}`);
    }
  });

  document.getElementById('vaultSearch').addEventListener('input', renderVaultTable);

  // Command palette
  document.getElementById('openCmdk').addEventListener('click', () => {
    document.getElementById('cmdkModal').classList.remove('hidden');
    const inp = document.getElementById('cmdkInput');
    inp.value = '';
    renderCmdk();
    inp.focus();
  });
  document.getElementById('cmdkInput').addEventListener('input', renderCmdk);

  document.querySelectorAll('[data-close-modal]').forEach(b => b.addEventListener('click', () => closeModal(b.dataset.closeModal)));
  document.querySelectorAll('.modal-backdrop').forEach(bd => bd.addEventListener('click', e => { if (e.target === bd) bd.classList.add('hidden'); }));

  document.addEventListener('keydown', e => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      document.getElementById('openCmdk').click();
    } else if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && state.view === 'workbench') {
      e.preventDefault();
      handleGenerateTemp();
    } else if (e.key === 'Escape') {
      ['adminModal', 'savePermModal', 'tokenIssuedModal', 'diffModal', 'cmdkModal'].forEach(closeModal);
      apPop.classList.add('hidden');
      apBtn.setAttribute('aria-expanded', 'false');
    }
  });
}

async function boot() {
  initThemeFromStorage();
  wireEvents();

  try {
    state.catalog = await fetchCatalog();
    state.catalog.modules.forEach(m => state.moduleMap.set(m.id, m));
    loadDraftOrPreset();
    renderPresets();
    syncAll(true);

    // Restore admin session if token exists in sessionStorage
    const existingTok = getAdminToken();
    if (existingTok) {
      try {
        await verifyAdminToken(existingTok);
        state.adminUnlocked = true;
        await refreshVault();
      } catch {
        setAdminToken('');
        state.adminUnlocked = false;
        paintAdminState();
      }
    } else {
      paintAdminState();
    }
  } catch (err) {
    showToast(`初始化失败: ${err.message}`);
  }
}

boot();
