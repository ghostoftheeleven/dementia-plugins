/**
 * Сирена — клиентский ESM-модуль плагина для Dementia Panel Runtime v2.
 * Глубокий мониторинг нод и мини-SIEM с активным реагированием.
 * Все запросы выполняются только в API плагина /api/p/sirena.
 */

const POLL_MS = 15000;
const PAGE_SIZE = 50;

const SEV_LABEL = {
  critical: 'Критическая',
  high: 'Высокая',
  medium: 'Средняя',
  low: 'Низкая',
  info: 'Инфо',
};

const SEV_CLASS = {
  critical: 'bg-bad-soft text-bad',
  high: 'bg-warn-soft text-warn',
  medium: 'bg-info-soft text-info',
  low: 'bg-soft text-muted',
  info: 'bg-soft text-faint',
};

const CAT_LABEL = {
  ssh: 'SSH',
  auth: 'Auth',
  exec: 'Exec',
  network: 'Сеть',
  fim: 'FIM',
  docker: 'Docker',
  systemd: 'Systemd',
  firewall: 'Firewall',
  anomaly: 'Аномалии',
  web: 'Веб / HTTP',
  wordpress: 'WordPress',
  waf: 'WAF',
  database: 'БД',
  mail: 'Почта',
  ftp: 'FTP',
  vpn: 'VPN / Прокси',
  dns: 'DNS',
  malware: 'Антивирус',
  kernel: 'Ядро / OOM',
};

const NODE_STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  error: 'Ошибка',
  not_installed: 'Не установлен',
};

const NODE_STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  error: 'bg-bad-soft text-bad',
  not_installed: 'bg-soft text-muted',
};

const ALERT_STATUS_LABEL = {
  open: 'Открыт',
  ack: 'В работе',
  resolved: 'Решён',
};

const TG_LEVEL_LABEL = {
  off: 'Выкл',
  critical: 'Только критические',
  high: 'Высокие и выше',
  medium: 'Средние и выше',
};

const MODULES = [
  { key: 'ssh', label: 'SSH, Auth, PAM и Cron' },
  { key: 'auditd', label: 'Auditd / Exec (автоустановка)' },
  { key: 'network', label: 'Сеть, ядро/OOM и Firewall (fail2ban/UFW/nftables/iptables)' },
  { key: 'fim', label: 'FIM (целостность файлов)' },
  { key: 'docker', label: 'Docker-события' },
  { key: 'systemd', label: 'Systemd и ClamAV' },
  { key: 'web', label: 'Веб, WordPress и WAF (Nginx/Apache/Caddy/Traefik/HAProxy/PHP-FPM/ModSecurity)' },
  { key: 'services', label: 'БД, почта и FTP (PG/MySQL/Redis/Mongo/ClickHouse/Mail/FTP)' },
  { key: 'vpn', label: 'VPN и прокси-ноды (Xray/VLESS, AmneziaWG/WG, Docker-прокси)' },
  { key: 'docker_logs', label: 'Docker-сервисы (Stalwart, AdGuard, RustDesk, Midnight)' },
];

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>',
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',
  ban: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/></svg>',
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',
  download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>',
  zap: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
  logs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h5"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>',
};

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function icon(name, className) {
  return (ICONS[name] || ICONS.shield).replace('<svg ', `<svg class="${className}" `);
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'sirena')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function apiPost(ctx, path, body) {
  return apiFetch(ctx, path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
}

function apiPatch(ctx, path, body) {
  return apiFetch(ctx, path, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
}

function num(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function fmtNum(value) {
  return num(value).toLocaleString('ru-RU');
}

function fmtTime(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  return new Date(time).toLocaleString('ru-RU', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

function fmtTimeShort(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  return new Date(time).toLocaleString('ru-RU', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit',
  });
}

function fmtAgo(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  if (!Number.isFinite(time)) return '—';
  const diff = Date.now() - time;
  if (diff < 60000) return 'только что';
  if (diff < 3600000) return `${Math.floor(diff / 60000)} мин назад`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)} ч назад`;
  return fmtTimeShort(value);
}

function evTs(ev) {
  return ev?.ts ?? ev?.created_at ?? ev?.timestamp ?? ev?.time ?? null;
}

function catLabel(cat) {
  return CAT_LABEL[cat] || cat || '—';
}

function sevBadge(sev) {
  const key = String(sev || 'info').toLowerCase();
  return `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${SEV_CLASS[key] || SEV_CLASS.info}">${esc(SEV_LABEL[key] || sev || '—')}</span>`;
}

function catBadge(cat) {
  return `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-accent-soft text-accent">${esc(catLabel(cat))}</span>`;
}

function errText(err, fallback) {
  const msg = err?.message || err?.error || '';
  return msg ? `${fallback}: ${msg}` : fallback;
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 500);
}

function toCsv(rows) {
  const cols = ['ts', 'severity', 'category', 'server', 'title', 'src_ip', 'username', 'process_name', 'pid', 'cmdline'];
  const cell = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const lines = [cols.map(cell).join(',')];
  for (const ev of rows) {
    lines.push([
      fmtTime(evTs(ev)),
      ev.severity || '',
      catLabel(ev.category),
      ev.server_name || ev.node_name || ev.server_id || '',
      ev.title || ev.summary || '',
      ev.src_ip || '',
      ev.username || '',
      ev.process_name || '',
      ev.pid ?? '',
      ev.cmdline || '',
    ].map(cell).join(','));
  }
  return `﻿${lines.join('\n')}`;
}

function modalShell(innerHtml, { maxWidth = '42rem' } = {}) {
  return `<div data-modal-backdrop style="position:fixed;inset:0;z-index:60;background:rgb(0 0 0 / 0.65);display:flex;align-items:center;justify-content:center;padding:1rem;">
    <div role="dialog" aria-modal="true" class="bg-card border border-line rounded-2xl w-full" style="max-width:${maxWidth};max-height:88vh;display:flex;flex-direction:column;box-shadow:var(--shadow-pop);">
      ${innerHtml}
    </div>
  </div>`;
}

function modalHeader(title, subtitle = '') {
  return `<div class="flex items-center justify-between px-5 py-4 border-b border-line shrink-0">
    <div class="min-w-0">
      <div class="text-base font-semibold text-ink truncate">${esc(title)}</div>
      ${subtitle ? `<div class="text-xs text-muted mt-0.5 truncate">${esc(subtitle)}</div>` : ''}
    </div>
    <button type="button" data-modal-close class="inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg border border-line bg-soft text-muted btn-press" aria-label="Закрыть">${icon('x', 'h-4 w-4')}</button>
  </div>`;
}

const INPUT_CLS = 'w-full rounded-lg border border-line bg-paper px-3 py-2 text-sm text-ink';
const BTN = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50';
const BTN_PRIMARY = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50';
const BTN_BAD = 'min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50';

const SECTIONS = [
  { id: 'overview', label: 'Обзор' },
  { id: 'analytics', label: 'Аналитика' },
  { id: 'events', label: 'События' },
  { id: 'alerts', label: 'Инциденты' },
  { id: 'nodes', label: 'Ноды' },
  { id: 'response', label: 'Реагирование' },
];

const EMPTY_EVENTS_FILTER = {
  server_id: '',
  category: '',
  severity: '',
  src_ip: '',
  username: '',
  q: '',
  alert_id: '',
  alert_label: '',
  offset: 0,
};

// Панель перемонтирует клиентский модуль при смене ctx.section (PluginWorkspaceView),
// поэтому фильтр перехода в «События» и список нод передаём через состояние уровня модуля.
let pendingEventsFilter = null;
let cachedNodes = [];
let nextMountId = 0;

export function mount(container, ctx) {
  const mountId = ++nextMountId;
  let disposed = false;
  let section = SECTIONS.some((s) => s.id === ctx.section) ? ctx.section : 'overview';
  let autoRefresh = true;
  let loading = false;
  let loadError = '';

  let overview = null;
  let nodes = cachedNodes.length ? cachedNodes.map((n) => ({ ...n })) : [];
  let blocks = [];
  let exclusions = [];
  let settings = null;

  const hasPendingFilter = section === 'events' && pendingEventsFilter && (Date.now() - pendingEventsFilter.ts) < 10000;
  const initialEventsFilter = hasPendingFilter
    ? { ...EMPTY_EVENTS_FILTER, ...pendingEventsFilter.filter, offset: 0 }
    : { ...EMPTY_EVENTS_FILTER };
  if (section !== 'events') pendingEventsFilter = null;

  const eventsState = {
    events: [], total: 0, loaded: false,
    filter: initialEventsFilter,
  };
  const alertsState = {
    alerts: [], total: 0, counts: { open: 0, ack: 0, resolved: 0 }, loaded: false,
    sshSummary: null,
    filter: { status: 'open', severity: '', server_id: '', offset: 0 },
  };
  const analyticsState = {
    days: 7,
    data: null,
    loaded: false,
    error: '',
    requestId: 0,
  };
  const selectedAlerts = new Set();

  const busy = new Set();
  const modals = { event: null, blockIp: null, logs: null, install: null, exclusion: null, mass: null };
  let logsData = { loading: false, text: '', nodeId: null };

  function closeAllModals() {
    modals.event = null; modals.blockIp = null; modals.logs = null; modals.install = null; modals.exclusion = null; modals.mass = null;
  }

  function hasOpenModal() {
    return Boolean(modals.event || modals.blockIp || modals.logs || modals.install || modals.exclusion || modals.mass);
  }

  function isBusy(key) {
    return busy.has(key);
  }

  function setBusy(key, on) {
    if (on) busy.add(key); else busy.delete(key);
  }

  function nodeName(serverId) {
    const node = nodes.find((n) => Number(n.server_id) === Number(serverId));
    return node?.name || `#${serverId}`;
  }

  function isIpBlocked(ip, serverId) {
    return blocks.some((b) => String(b.ip) === String(ip) && (serverId == null || Number(b.server_id) === Number(serverId)) && (b.active === undefined || b.active));
  }

  function toast(msg, type) {
    ctx.toast?.(msg, type);
  }

  function navigate(next) {
    if (!SECTIONS.some((s) => s.id === next)) return;
    if (next !== 'events') pendingEventsFilter = null;
    section = next;
    try { ctx.onNavigateSection?.(next); } catch { /* noop */ }
    render();
    void loadSection();
  }

  function openEventsWithFilter(patch) {
    const nextFilter = { ...EMPTY_EVENTS_FILTER, ...patch, offset: 0 };
    eventsState.filter = nextFilter;
    eventsState.events = [];
    eventsState.total = 0;
    eventsState.loaded = false;
    if (section !== 'events') {
      pendingEventsFilter = { filter: { ...nextFilter }, ts: Date.now(), fromMountId: mountId };
      navigate('events');
    } else {
      pendingEventsFilter = null;
      render();
      void loadSection();
    }
  }

  // ---------- Загрузка данных ----------

  async function loadSection(silent = false) {
    if (disposed) return;
    if (!silent) loading = true;
    if (!silent) render();
    try {
      if (section === 'overview') {
        const data = await apiFetch(ctx, '/overview');
        if (disposed) return;
        overview = data;
        if (Array.isArray(data?.nodes)) nodes = mergeNodes(data.nodes);
      } else if (section === 'events') {
        await loadEvents();
      } else if (section === 'analytics') {
        await loadAnalytics(silent);
      } else if (section === 'alerts') {
        await loadAlerts();
        if (!blocks.length) void loadBlocks();
      } else if (section === 'nodes') {
        const data = await apiFetch(ctx, '/nodes');
        if (disposed) return;
        nodes = mergeNodes(Array.isArray(data?.nodes) ? data.nodes : []);
      } else if (section === 'response') {
        await Promise.all([loadBlocks(), loadExclusions(), loadSettings()]);
      }
      loadError = '';
    } catch (err) {
      if (!disposed) loadError = errText(err, 'Не удалось загрузить данные');
    } finally {
      if (!disposed) {
        loading = false;
        render();
      }
    }
  }

  function mergeNodes(list) {
    const byId = new Map(nodes.map((n) => [Number(n.server_id), n]));
    for (const n of list) byId.set(Number(n.server_id), { ...byId.get(Number(n.server_id)), ...n });
    const merged = [...byId.values()];
    cachedNodes = merged.map((n) => ({ ...n }));
    return merged;
  }

  async function loadEvents() {
    const data = await apiFetch(ctx, `/events?${eventsQueryString()}`);
    if (disposed) return;
    if (pendingEventsFilter && pendingEventsFilter.fromMountId !== mountId) {
      pendingEventsFilter = null;
    }
    eventsState.events = Array.isArray(data?.events) ? data.events : [];
    eventsState.total = num(data?.total, eventsState.events.length);
    if (eventsState.filter.alert_id && data?.alert?.title && !eventsState.filter.alert_label) {
      eventsState.filter.alert_label = String(data.alert.title);
    }
    eventsState.loaded = true;
    if (!nodes.length) void loadNodesQuiet();
  }

  async function loadNodesQuiet() {
    try {
      const data = await apiFetch(ctx, '/nodes');
      if (disposed) return;
      nodes = mergeNodes(Array.isArray(data?.nodes) ? data.nodes : []);
    } catch { /* noop */ }
  }

  async function loadAnalytics(silent = false) {
    const days = analyticsState.days;
    const requestId = ++analyticsState.requestId;
    if (!silent) analyticsState.error = '';
    try {
      const data = await apiFetch(ctx, `/analytics?days=${days}`);
      if (disposed || requestId !== analyticsState.requestId || days !== analyticsState.days) return;
      analyticsState.data = data && typeof data === 'object' ? data : {};
      analyticsState.loaded = true;
      analyticsState.error = '';
    } catch (err) {
      if (disposed || requestId !== analyticsState.requestId || days !== analyticsState.days) return;
      analyticsState.loaded = true;
      analyticsState.error = errText(err, 'Не удалось загрузить аналитику');
    }
  }

  async function loadAlerts() {
    const f = alertsState.filter;
    const params = new URLSearchParams();
    if (f.status && f.status !== 'all') params.set('status', f.status);
    if (f.severity) params.set('severity', f.severity);
    if (f.server_id) params.set('server_id', f.server_id);
    params.set('limit', String(PAGE_SIZE));
    params.set('offset', String(f.offset));
    const data = await apiFetch(ctx, `/alerts?${params.toString()}`);
    if (disposed) return;
    alertsState.alerts = Array.isArray(data?.alerts) ? data.alerts : [];
    alertsState.total = num(data?.total, alertsState.alerts.length);
    if (data?.counts) alertsState.counts = { open: num(data.counts.open), ack: num(data.counts.ack), resolved: num(data.counts.resolved) };
    alertsState.sshSummary = data?.ssh_summary && num(data.ssh_summary.alerts) > 0 ? data.ssh_summary : null;
    alertsState.loaded = true;
    if (!nodes.length) void loadNodesQuiet();
  }

  async function loadBlocks() {
    const data = await apiFetch(ctx, '/blocks?active_only=1');
    if (disposed) return;
    blocks = Array.isArray(data?.blocks) ? data.blocks : [];
  }

  async function loadExclusions() {
    try {
      const data = await apiFetch(ctx, '/exclusions');
      if (disposed) return;
      exclusions = Array.isArray(data?.exclusions) ? data.exclusions : [];
    } catch { /* noop */ }
  }

  async function loadSettings() {
    if (settings) return;
    try {
      const data = await apiFetch(ctx, '/settings');
      if (disposed) return;
      settings = data?.settings && typeof data.settings === 'object' ? data.settings : (data || {});
    } catch { settings = settings || {}; }
  }

  // ---------- Шапка и навигация ----------

  function renderTopbar() {
    return `<div class="flex flex-wrap items-center justify-end gap-2">
      <button type="button" data-toggle-autorefresh class="${BTN}" aria-pressed="${autoRefresh}">
        <span class="inline-block w-3.5 h-3.5 rounded-full ${autoRefresh ? 'bg-ok-soft text-ok' : 'bg-soft text-faint'}" style="display:inline-flex;align-items:center;justify-content:center;">
          <span style="width:6px;height:6px;border-radius:9999px;background:currentColor;display:block;"></span>
        </span>
        Автообновление ${autoRefresh ? 'вкл' : 'выкл'}
      </button>
      ${section === 'analytics' ? '' : `<button type="button" data-refresh class="${BTN}" ${loading ? 'disabled' : ''}>${icon('refresh', 'h-4 w-4')}Обновить</button>`}
    </div>`;
  }

  function statCard(label, value, sub = '', iconName = 'activity', tone = '') {
    return `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2">
        <div class="text-xs text-muted">${esc(label)}</div>
        <span class="${tone || 'text-faint'}">${icon(iconName, 'h-4 w-4')}</span>
      </div>
      <div class="mt-2 text-2xl font-bold font-mono tabular-nums text-ink">${esc(value)}</div>
      ${sub ? `<div class="mt-1 text-xs text-faint">${sub}</div>` : ''}
    </div>`;
  }

  // ---------- Обзор ----------

  function renderOverview() {
    if (!overview) {
      return loadError
        ? `<div class="bg-bad-soft text-bad rounded-xl p-4 text-sm">${esc(loadError)}</div>`
        : `<div class="text-sm text-muted p-4">Загрузка обзора…</div>`;
    }
    const s = overview.summary || {};
    const running = num(s.running_nodes);
    const installed = num(s.installed_nodes);
    const total = num(s.total_nodes);

    if (installed === 0) {
      return `<div class="bg-card border border-line rounded-2xl p-6 text-center space-y-4">
        <div class="flex justify-center text-info">${icon('shield', 'h-4 w-4')}</div>
        <div class="text-lg font-semibold text-ink">Сирена ещё не установлена ни на одну ноду</div>
        <div class="text-sm text-muted" style="max-width:36rem;margin:0 auto;">
          Сирена — это глубокий аудит нод и мини-SIEM: SSH и аутентификация, запуск процессов (auditd),
          сетевые подключения и сканирование портов, целостность файлов (FIM), Docker и systemd.
          Обнаруженные угрозы превращаются в инциденты, а активное реагирование блокирует IP через
          nftables/iptables, завершает вредоносные процессы и сбрасывает SSH-сессии атакующих.
        </div>
        <div class="flex justify-center">
          <button type="button" data-nav="nodes" class="${BTN_PRIMARY}">${icon('server', 'h-4 w-4')}Установить на ноды</button>
        </div>
      </div>`;
    }

    const kpis = `<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
      ${statCard('Активные агенты', `${running} / ${installed}`, `Всего нод: ${total}`, 'server', running > 0 ? 'text-ok' : 'text-warn')}
      ${statCard('События за 24 ч', fmtNum(s.events_24h), 'Собрано со всех агентов', 'activity', 'text-info')}
      ${statCard('Открытые инциденты', fmtNum(s.open_alerts), `Критических: ${num(s.critical_alerts)} · высоких: ${num(s.high_alerts)}`, 'alert', num(s.critical_alerts) > 0 ? 'text-bad' : 'text-warn')}
      ${statCard('Заблокировано IP', fmtNum(s.active_blocks), 'Активные блокировки nftables/iptables', 'ban', 'text-bad')}
    </div>`;

    const timeline = Array.isArray(overview.timeline_24h) ? overview.timeline_24h : [];
    const maxTotal = Math.max(1, ...timeline.map((h) => num(h.total)));
    const bars = timeline.map((h) => {
      const t = num(h.total);
      const hp = num(h.high_plus);
      const hPct = Math.max(2, Math.round((t / maxTotal) * 100));
      const hpPct = t > 0 ? Math.min(100, Math.round((hp / Math.max(1, t)) * 100)) : 0;
      const hourLabel = h.hour ?? '';
      return `<div title="${esc(String(hourLabel))}: всего ${t}, высокая важность ${hp}" style="flex:1;display:flex;flex-direction:column;justify-content:flex-end;min-width:4px;height:100%;">
        <div style="height:${hPct}%;background:var(--color-info);border-radius:2px 2px 0 0;position:relative;overflow:hidden;">
          ${hp > 0 ? `<div style="position:absolute;bottom:0;left:0;right:0;height:${hpPct}%;background:var(--color-bad);"></div>` : ''}
        </div>
      </div>`;
    }).join('');
    const chart = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between">
        <div class="text-sm font-semibold text-ink">Активность за 24 часа</div>
        <div class="flex items-center gap-3 text-xs text-faint">
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-info);display:inline-block;"></span>События</span>
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-bad);display:inline-block;"></span>Высокая важность</span>
        </div>
      </div>
      <div style="display:flex;align-items:flex-end;gap:2px;height:120px;margin-top:12px;">${bars || '<div class="text-xs text-faint">Нет данных</div>'}</div>
    </div>`;

    const topIps = Array.isArray(overview.top_ips) ? overview.top_ips : [];
    const topIpsHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="text-sm font-semibold text-ink">Топ атакующих IP (24ч)</div>
      <div class="mt-3 space-y-2">
        ${topIps.length === 0 ? '<div class="text-xs text-faint">Атакующих IP не обнаружено</div>' : topIps.slice(0, 8).map((row) => {
          const blocked = num(row.blocked) > 0 || row.blocked === true || isIpBlocked(row.ip);
          return `<div class="flex items-center justify-between gap-2 flex-wrap">
            <div class="flex items-center gap-2 min-w-0">
              <button type="button" data-filter-ip="${esc(row.ip)}" class="font-mono text-sm text-ink btn-press truncate">${esc(row.ip)}</button>
              ${row.nodes ? `<span class="text-xs text-faint">${esc(String(row.nodes))} нод</span>` : ''}
            </div>
            <div class="flex items-center gap-2">
              <span class="font-mono text-xs text-muted tabular-nums">${fmtNum(row.count)}</span>
              ${blocked
                ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-bad-soft text-bad">Заблокирован</span>'
                : (ctx.readOnly ? '' : `<button type="button" data-block-ip="${esc(row.ip)}" class="inline-flex items-center rounded-lg border border-line bg-soft px-2 py-1 text-xs text-bad btn-press">Заблокировать</button>`)}
            </div>
          </div>`;
        }).join('')}
      </div>
    </div>`;

    const cats = Array.isArray(overview.by_category) ? overview.by_category : [];
    const maxCat = Math.max(1, ...cats.map((c) => num(c.count)));
    const catsHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="text-sm font-semibold text-ink">Категории событий (24ч)</div>
      <div class="mt-3 space-y-2">
        ${cats.length === 0 ? '<div class="text-xs text-faint">Событий пока нет</div>' : cats.map((c) => {
          const pct = Math.round((num(c.count) / maxCat) * 100);
          return `<button type="button" data-filter-category="${esc(c.category)}" class="w-full btn-press" style="text-align:left;">
            <div class="flex items-center justify-between text-xs">
              <span class="text-ink">${esc(catLabel(c.category))}</span>
              <span class="font-mono text-muted tabular-nums">${fmtNum(c.count)}</span>
            </div>
            <div style="height:6px;border-radius:3px;background:var(--color-soft);margin-top:4px;overflow:hidden;">
              <div style="height:100%;width:${pct}%;background:var(--color-info);border-radius:3px;"></div>
            </div>
          </button>`;
        }).join('')}
      </div>
    </div>`;

    const recent = Array.isArray(overview.recent_alerts) ? overview.recent_alerts : [];
    const recentHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between">
        <div class="text-sm font-semibold text-ink">Последние инциденты</div>
        <button type="button" data-nav="alerts" class="${BTN}">Все инциденты</button>
      </div>
      <div class="mt-3 space-y-2">
        ${recent.length === 0 ? '<div class="text-xs text-faint">Открытых инцидентов нет — всё спокойно</div>' : recent.slice(0, 6).map((a) => `
          <div class="flex items-center justify-between gap-2 flex-wrap border border-line rounded-xl p-3">
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-2 flex-wrap">
                ${sevBadge(a.severity)}
                <span class="text-sm text-ink truncate">${esc(a.title || 'Инцидент')}</span>
              </div>
              <div class="mt-1 text-xs text-faint">${esc(a.server_name || nodeName(a.server_id))} · ${fmtAgo(a.last_seen || a.updated_at || a.created_at)}${a.src_ip ? ` · <span class="font-mono">${esc(a.src_ip)}</span>` : ''}</div>
            </div>
            <div class="flex items-center gap-2">
              <button type="button" data-alert-events="${Number(a.id)}" data-alert-server="${Number(a.server_id)}" data-alert-ip="${esc(a.src_ip || '')}" class="inline-flex items-center rounded-lg border border-line bg-soft px-2 py-1 text-xs text-ink btn-press">События</button>
              ${!ctx.readOnly && a.src_ip ? `<button type="button" data-block-ip="${esc(a.src_ip)}" data-block-server="${Number(a.server_id)}" class="inline-flex items-center rounded-lg border border-line bg-soft px-2 py-1 text-xs text-bad btn-press">Заблокировать IP</button>` : ''}
            </div>
          </div>`).join('')}
      </div>
    </div>`;

    return `<div class="space-y-4">
      <div>
        <div class="text-xl font-bold text-ink">Сирена — Обзор безопасности</div>
        <div class="text-xs text-muted mt-1">SIEM &amp; Intrusion Response Engine for Node Audit</div>
      </div>
      ${kpis}
      ${chart}
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">${topIpsHtml}${catsHtml}</div>
      ${recentHtml}
    </div>`;
  }

  function renderAnalytics() {
    const state = analyticsState;
    const periodBtn = (days, label) => {
      const active = state.days === days;
      const cls = active ? 'bg-brand text-on-accent font-bold' : 'text-muted';
      return `<button type="button" data-analytics-days="${days}" aria-pressed="${active}" class="min-h-9 inline-flex items-center rounded-lg px-3 text-xs btn-press ${cls}">${label}</button>`;
    };
    const header = `<div class="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
      <div class="min-w-0">
        <div class="text-xl font-bold text-ink">Аналитика</div>
        <div class="text-xs text-muted mt-1" style="max-width:46rem;">Динамика событий, распределение категорий и корреляция источников атак между нодами. Корреляция носит аналитический характер и не запускает автоматическое реагирование.</div>
      </div>
      <div class="flex items-center gap-2 flex-wrap shrink-0">
        <div class="inline-flex items-center rounded-xl border border-line bg-soft p-1" role="group" aria-label="Период аналитики">
          ${periodBtn(1, '24 часа')}${periodBtn(7, '7 дней')}${periodBtn(30, '30 дней')}
        </div>
        <button type="button" data-refresh class="${BTN}" ${loading ? 'disabled' : ''}>${icon('refresh', 'h-4 w-4')}Обновить</button>
      </div>
    </div>`;

    if ((!state.loaded || loading) && !state.data) {
      return `<div class="space-y-4">${header}
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">${[1, 2, 3, 4].map(() => '<div class="bg-card border border-line rounded-2xl p-4"><div style="height:12px;width:55%;border-radius:6px;background:var(--color-soft);"></div><div class="mt-3" style="height:26px;width:42%;border-radius:7px;background:var(--color-soft);"></div><div class="mt-2" style="height:10px;width:70%;border-radius:5px;background:var(--color-soft);"></div></div>').join('')}</div>
        <div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">Загрузка аналитики…</div>
      </div>`;
    }

    if (state.error && !state.data) {
      return `<div class="space-y-4">${header}
        <div class="bg-card border border-line rounded-2xl p-6 text-center space-y-3">
          <div class="flex justify-center text-bad">${icon('alert', 'h-8 w-8')}</div>
          <div class="text-base font-semibold text-ink">Аналитика временно недоступна</div>
          <div class="text-sm text-bad" style="max-width:38rem;margin:0 auto;">${esc(state.error)}</div>
          <div class="flex justify-center"><button type="button" data-refresh class="${BTN_PRIMARY}">${icon('refresh', 'h-4 w-4')}Повторить</button></div>
        </div>
      </div>`;
    }

    const data = state.data || {};
    const totalEvents = num(data.total_events);
    const totalAlerts = num(data.total_alerts);
    const openAlerts = num(data.open_alerts);
    const affectedNodes = Array.isArray(data.affected_nodes) ? data.affected_nodes.length : num(data.affected_nodes);
    const daily = (Array.isArray(data.daily) ? data.daily : [])
      .map((row) => ({ date: String(row?.date || ''), events: num(row?.events), alerts: num(row?.alerts) }))
      .filter((row) => row.date || row.events || row.alerts)
      .sort((a, b) => String(a.date).localeCompare(String(b.date)));
    const categories = (Array.isArray(data.categories) ? data.categories : [])
      .map((row) => ({ category: String(row?.category || ''), count: num(row?.count) }))
      .filter((row) => row.category && row.count > 0)
      .sort((a, b) => b.count - a.count);
    const groups = (Array.isArray(data.groups) ? data.groups : [])
      .map((row) => ({
        source: String(row?.source || row?.src_ip || ''),
        nodes: (Array.isArray(row?.nodes) ? row.nodes : [])
          .map((node) => String(typeof node === 'object' && node ? (node.name || node.host || node.server_id || '') : node || ''))
          .filter(Boolean),
        count: num(row?.count),
        severity: String(row?.severity || 'info'),
        last_at: row?.last_at || row?.last_seen_at || '',
      }))
      .filter((row) => row.source && row.nodes.length >= 2);
    const actions = (Array.isArray(data.actions) ? data.actions : [])
      .map((row) => ({ ts: row?.ts || row?.created_at || '', action: String(row?.action || ''), actor: String(row?.actor || ''), detail: String(row?.detail || '') }))
      .filter((row) => row.ts || row.action || row.actor || row.detail);
    const hasDailyActivity = daily.some((row) => row.events > 0 || row.alerts > 0);
    const hasData = totalEvents > 0 || totalAlerts > 0 || openAlerts > 0 || affectedNodes > 0
      || hasDailyActivity || categories.length > 0 || groups.length > 0 || actions.length > 0;

    if (!hasData) {
      return `<div class="space-y-4">${header}
        <div class="bg-card border border-line rounded-2xl p-8 text-center space-y-3">
          <div class="flex justify-center text-info">${icon('activity', 'h-9 w-9')}</div>
          <div class="text-lg font-semibold text-ink">За выбранный период событий не обнаружено</div>
          <div class="text-sm text-muted" style="max-width:34rem;margin:0 auto;">Попробуйте увеличить период анализа или вернуться позже — аналитика обновляется по мере поступления событий с нод.</div>
        </div>
      </div>`;
    }

    const fmtDay = (value) => {
      const time = Date.parse(value || '');
      if (!Number.isFinite(time)) return esc(value || '—');
      return esc(new Date(time).toLocaleDateString('ru-RU', { day: '2-digit', month: 'short' }));
    };
    const actionLabel = (action) => {
      const labels = {
        status_change: 'Изменение статуса инцидента',
        ssh_response_resolve: 'Реагирование на перебор SSH',
        exclusion_resolve: 'Закрытие по правилу исключения',
      };
      if (labels[action]) return labels[action];
      if (/^[a-z0-9_.:-]+$/i.test(action || '')) return 'Действие оператора';
      return action || 'Действие оператора';
    };
    const actionDetail = (detail) => String(detail || '').replace(
      /статус (open|ack|resolved) → (open|ack|resolved)/,
      (_match, from, to) => `статус ${ALERT_STATUS_LABEL[from] || from} → ${ALERT_STATUS_LABEL[to] || to}`,
    );
    const plural = (count, forms) => {
      const abs = Math.abs(num(count)) % 100;
      const digit = abs % 10;
      if (abs > 10 && abs < 20) return forms[2];
      if (digit > 1 && digit < 5) return forms[1];
      if (digit === 1) return forms[0];
      return forms[2];
    };

    const kpis = `<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
      ${statCard('События', fmtNum(totalEvents), `за ${state.days === 1 ? '24 часа' : `${state.days} ${plural(state.days, ['день', 'дня', 'дней'])}`}`, 'activity', 'text-info')}
      ${statCard('Инциденты', fmtNum(totalAlerts), 'создано за период', 'alert', totalAlerts > 0 ? 'text-warn' : 'text-ok')}
      ${statCard('Открытые инциденты', fmtNum(openAlerts), 'требуют внимания оператора', 'shield', openAlerts > 0 ? 'text-bad' : 'text-ok')}
      ${statCard('Затронуто нод', fmtNum(affectedNodes), 'с событиями за период', 'server', 'text-info')}
    </div>`;

    const trendBody = (() => {
      if (!daily.length) return '<div class="text-xs text-faint py-8 text-center">Нет данных по дням за выбранный период</div>';
      const width = 720;
      const height = 190;
      const padL = 38;
      const padR = 14;
      const padT = 16;
      const padB = 34;
      const chartW = width - padL - padR;
      const chartH = height - padT - padB;
      const max = Math.max(1, ...daily.map((row) => Math.max(row.events, row.alerts)));
      const step = chartW / Math.max(1, daily.length);
      const barW = Math.max(3, Math.min(16, step * 0.28));
      const y = (value) => padT + chartH - (value / max) * chartH;
      const grid = [0, 0.5, 1].map((part) => {
        const yy = padT + chartH - chartH * part;
        const value = Math.round(max * part);
        return `<line x1="${padL}" y1="${yy}" x2="${width - padR}" y2="${yy}" stroke="var(--color-line)" stroke-width="1" stroke-dasharray="${part === 0 ? 'none' : '3 4'}"/><text x="${padL - 7}" y="${yy + 3}" text-anchor="end" font-size="10" fill="currentColor">${fmtNum(value)}</text>`;
      }).join('');
      const bars = daily.map((row, index) => {
        const center = padL + step * index + step / 2;
        const eventsH = Math.max(row.events > 0 ? 2 : 0, padT + chartH - y(row.events));
        const alertsH = Math.max(row.alerts > 0 ? 2 : 0, padT + chartH - y(row.alerts));
        return `<g>
          <title>${fmtDay(row.date)} — события: ${fmtNum(row.events)}, инциденты: ${fmtNum(row.alerts)}</title>
          <rect x="${(center - barW - 1).toFixed(2)}" y="${y(row.events).toFixed(2)}" width="${barW.toFixed(2)}" height="${eventsH.toFixed(2)}" rx="2" fill="var(--color-info)"/>
          <rect x="${(center + 1).toFixed(2)}" y="${y(row.alerts).toFixed(2)}" width="${barW.toFixed(2)}" height="${alertsH.toFixed(2)}" rx="2" fill="var(--color-bad)"/>
        </g>`;
      }).join('');
      const labelIndexes = daily.length <= 8
        ? daily.map((_, index) => index)
        : [...new Set([0, Math.floor((daily.length - 1) / 2), daily.length - 1])];
      const labels = labelIndexes.map((index) => {
        const row = daily[index];
        const center = padL + step * index + step / 2;
        const anchor = index === 0 ? 'start' : index === daily.length - 1 ? 'end' : 'middle';
        const x = index === 0 ? padL : index === daily.length - 1 ? width - padR : center;
        return `<text x="${x.toFixed(2)}" y="${height - 10}" text-anchor="${anchor}" font-size="10" fill="currentColor">${fmtDay(row.date)}</text>`;
      }).join('');
      return `<div style="overflow-x:auto;"><div style="min-width:34rem;">
        <svg viewBox="0 0 ${width} ${height}" class="w-full text-faint" role="img" aria-label="Динамика событий и инцидентов по дням" style="display:block;height:auto;">
          ${grid}${bars}${labels}
        </svg>
      </div></div>`;
    })();

    const trend = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Дневная динамика</div>
          <div class="text-xs text-faint mt-0.5">События и созданные инциденты по датам</div>
        </div>
        <div class="flex items-center gap-3 text-xs text-faint">
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-info);display:inline-block;"></span>События</span>
          <span class="inline-flex items-center gap-1"><span style="width:8px;height:8px;border-radius:2px;background:var(--color-bad);display:inline-block;"></span>Инциденты</span>
        </div>
      </div>
      <div class="mt-3">${trendBody}</div>
    </section>`;

    const maxCategory = Math.max(1, ...categories.map((row) => row.count));
    const categoryTotal = Math.max(1, categories.reduce((sum, row) => sum + row.count, 0));
    const categoriesHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Категории событий</div>
          <div class="text-xs text-faint mt-0.5">Нажмите на категорию, чтобы открыть ленту событий</div>
        </div>
        <span class="text-info">${icon('activity', 'h-4 w-4')}</span>
      </div>
      <div class="mt-3 space-y-2.5">
        ${categories.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Категорий за период нет</div>' : categories.slice(0, 10).map((row) => {
          const pct = Math.max(2, Math.round((row.count / maxCategory) * 100));
          const share = Math.round((row.count / categoryTotal) * 100);
          return `<button type="button" data-filter-category="${esc(row.category)}" class="w-full btn-press" style="text-align:left;">
            <div class="flex items-center justify-between gap-2 text-xs">
              <span class="text-ink truncate">${esc(catLabel(row.category))}</span>
              <span class="font-mono text-muted tabular-nums shrink-0">${fmtNum(row.count)} · ${share}%</span>
            </div>
            <div style="height:7px;border-radius:4px;background:var(--color-soft);margin-top:5px;overflow:hidden;">
              <div style="height:100%;width:${pct}%;background:linear-gradient(90deg,var(--color-info),var(--color-accent));border-radius:4px;"></div>
            </div>
          </button>`;
        }).join('')}
      </div>
    </section>`;

    const groupsHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-start justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Скоррелированные источники</div>
          <div class="text-xs text-faint mt-0.5">Один источник затронул минимум две ноды. Автоматическое реагирование не выполняется.</div>
        </div>
        <span class="text-warn">${icon('zap', 'h-4 w-4')}</span>
      </div>
      <div class="mt-3 space-y-2.5">
        ${groups.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Пересечений источников между нодами не обнаружено</div>' : groups.slice(0, 8).map((row) => {
          const shownNodes = row.nodes.slice(0, 4);
          const restNodes = row.nodes.length - shownNodes.length;
          return `<article class="border border-line rounded-xl p-3 bg-paper">
            <div class="flex items-start justify-between gap-2 flex-wrap">
              <div class="min-w-0">
                <div class="font-mono text-sm text-ink break-all">${esc(row.source)}</div>
                <div class="mt-1 text-xs text-faint">${fmtNum(row.count)} ${plural(row.count, ['событие', 'события', 'событий'])} · последняя активность ${fmtAgo(row.last_at)}</div>
              </div>
              <div class="flex items-center gap-2 shrink-0">${sevBadge(row.severity)}</div>
            </div>
            <div class="mt-2.5 flex items-center gap-1.5 flex-wrap">
              ${shownNodes.map((node) => `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs bg-soft text-muted">${esc(node)}</span>`).join('')}
              ${restNodes > 0 ? `<span class="text-xs text-faint">+${fmtNum(restNodes)}</span>` : ''}
            </div>
            <div class="mt-3 flex items-center justify-between gap-2 flex-wrap">
              <span class="text-xs text-faint">Затронуто: <span class="font-mono tabular-nums text-muted">${fmtNum(row.nodes.length)} ${plural(row.nodes.length, ['нода', 'ноды', 'нод'])}</span></span>
              <button type="button" data-analytics-source="${esc(row.source)}" class="${BTN}">${icon('eye', 'h-4 w-4')}События источника</button>
            </div>
          </article>`;
        }).join('')}
      </div>
    </section>`;

    const actionsHtml = `<section class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2">
        <div>
          <div class="text-sm font-semibold text-ink">Лента действий операторов</div>
          <div class="text-xs text-faint mt-0.5">Ручные решения и изменения статусов за выбранный период</div>
        </div>
        <span class="text-info">${icon('logs', 'h-4 w-4')}</span>
      </div>
      <div class="mt-4">
        ${actions.length === 0 ? '<div class="text-xs text-faint py-6 text-center">Действий операторов за период не зафиксировано</div>' : `<ol class="space-y-0" style="list-style:none;margin:0;padding:0;">${actions.slice(0, 12).map((row, index) => `
          <li class="flex gap-3">
            <div class="flex flex-col items-center shrink-0" style="width:14px;">
              <span style="width:9px;height:9px;border-radius:9999px;background:${index === 0 ? 'var(--color-info)' : 'var(--color-line)'};margin-top:5px;box-shadow:0 0 0 3px var(--color-card);"></span>
              ${index < Math.min(actions.length, 12) - 1 ? '<span style="width:1px;flex:1;background:var(--color-line);min-height:28px;"></span>' : ''}
            </div>
            <div class="min-w-0 flex-1 pb-4">
              <div class="flex items-center gap-2 flex-wrap text-xs">
                <span class="font-mono text-faint tabular-nums">${fmtTime(row.ts)}</span>
                ${row.actor ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 bg-soft text-muted">${esc(row.actor)}</span>` : ''}
              </div>
              <div class="mt-1 text-sm text-ink">${esc(actionLabel(row.action))}</div>
              ${row.detail ? `<div class="mt-0.5 text-xs text-muted break-words">${esc(actionDetail(row.detail))}</div>` : ''}
            </div>
          </li>`).join('')}</ol>`}
      </div>
    </section>`;

    const staleError = state.error ? `<div class="rounded-xl border border-line bg-bad-soft px-3.5 py-2.5 text-sm text-bad flex items-center justify-between gap-2 flex-wrap">
      <span>${esc(state.error)}. Показаны последние загруженные данные.</span>
      <button type="button" data-refresh class="${BTN}">Повторить</button>
    </div>` : '';

    return `<div class="space-y-4">
      ${header}
      ${staleError}
      ${kpis}
      ${trend}
      <div class="grid grid-cols-1 xl:grid-cols-5 gap-4">
        <div class="xl:col-span-2">${categoriesHtml}</div>
        <div class="xl:col-span-3">${groupsHtml}</div>
      </div>
      ${actionsHtml}
    </div>`;
  }

  // ---------- События ----------

  function eventsQueryString(extraLimit) {
    const f = eventsState.filter;
    const params = new URLSearchParams();
    if (f.alert_id) params.set('alert_id', f.alert_id);
    if (f.server_id) params.set('server_id', f.server_id);
    if (f.category) params.set('category', f.category);
    if (f.severity) params.set('severity', f.severity);
    if (f.src_ip) params.set('src_ip', f.src_ip);
    if (f.username) params.set('username', f.username);
    if (f.q) params.set('q', f.q);
    params.set('limit', String(extraLimit || PAGE_SIZE));
    params.set('offset', String(extraLimit ? 0 : f.offset));
    return params.toString();
  }

  function renderEvents() {
    const f = eventsState.filter;
    const nodeOptions = ['<option value="">Все ноды</option>']
      .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${String(f.server_id) === String(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    const catOptions = ['<option value="">Все категории</option>']
      .concat(Object.keys(CAT_LABEL).map((c) => `<option value="${c}" ${f.category === c ? 'selected' : ''}>${esc(CAT_LABEL[c])}</option>`)).join('');
    const sevOptions = ['<option value="">Любая критичность</option>']
      .concat(Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${f.severity === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`)).join('');

    const filterBar = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <select data-f="server_id" class="${INPUT_CLS}">${nodeOptions}</select>
        <select data-f="category" class="${INPUT_CLS}">${catOptions}</select>
        <select data-f="severity" class="${INPUT_CLS}">${sevOptions}</select>
        <input data-f="src_ip" value="${esc(f.src_ip)}" placeholder="IP-адрес" class="${INPUT_CLS} font-mono" />
        <input data-f="username" value="${esc(f.username)}" placeholder="Пользователь" class="${INPUT_CLS}" />
        <input data-f="q" value="${esc(f.q)}" placeholder="Поиск по тексту / команде" class="${INPUT_CLS}" />
        <div class="flex items-center gap-2 flex-wrap">
          <button type="button" data-events-reset class="${BTN}">Сбросить</button>
        </div>
        <div class="flex items-center gap-2 flex-wrap">
          <button type="button" data-export="json" class="${BTN}">${icon('download', 'h-4 w-4')}Экспорт JSON</button>
          <button type="button" data-export="csv" class="${BTN}">${icon('download', 'h-4 w-4')}Экспорт CSV</button>
        </div>
      </div>
    </div>`;

    const rows = eventsState.events;
    const page = Math.floor(f.offset / PAGE_SIZE) + 1;
    const pages = Math.max(1, Math.ceil(eventsState.total / PAGE_SIZE));

    const rowHtml = (ev) => {
      const count = num(ev.count, 1);
      const mitre = ev.mitre || ev.mitre_technique || ev.technique || '';
      const cmd = ev.cmdline || '';
      return `<div role="button" tabindex="0" data-event-open="${Number(ev.id)}" class="w-full btn-press border border-line rounded-xl p-3 bg-card cursor-pointer" style="text-align:left;">
        <div class="flex items-center gap-2 flex-wrap">
          <span class="font-mono text-xs text-faint tabular-nums">${fmtTime(evTs(ev))}</span>
          ${sevBadge(ev.severity)}
          ${catBadge(ev.category)}
          <span class="text-xs text-muted">${esc(ev.server_name || nodeName(ev.server_id))}</span>
          ${count > 1 ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-brand-soft text-ink">×${count}</span>` : ''}
          ${mitre ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-warn-soft text-warn font-mono">${esc(mitre)}</span>` : ''}
        </div>
        <div class="mt-1.5 text-sm text-ink">${esc(ev.title || ev.summary || 'Событие')}</div>
        ${ev.summary && ev.title ? `<div class="mt-0.5 text-xs text-muted truncate">${esc(ev.summary)}</div>` : ''}
        <div class="mt-1.5 flex items-center gap-3 flex-wrap text-xs text-faint">
          ${ev.src_ip ? `<button type="button" data-filter-ip="${esc(ev.src_ip)}" class="font-mono text-info btn-press">${esc(ev.src_ip)}</button>` : ''}
          ${ev.username ? `<span>Пользователь: <span class="text-muted">${esc(ev.username)}</span></span>` : ''}
          ${ev.process_name ? `<span class="font-mono text-muted truncate" style="max-width:16rem;">${esc(ev.process_name)}</span>` : ''}
          ${cmd ? `<span class="font-mono truncate" style="max-width:20rem;">${esc(cmd)}</span>` : ''}
        </div>
      </div>`;
    };

    const list = rows.length === 0
      ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${eventsState.loaded ? 'События не найдены — измените фильтры' : 'Загрузка событий…'}</div>`
      : `<div class="space-y-2">${rows.map(rowHtml).join('')}</div>`;

    const pager = `<div class="flex items-center justify-between flex-wrap gap-2">
      <div class="text-xs text-muted">Всего: <span class="font-mono tabular-nums">${fmtNum(eventsState.total)}</span> · страница ${page} из ${pages}</div>
      <div class="flex items-center gap-2">
        <button type="button" data-events-prev class="${BTN}" ${f.offset <= 0 ? 'disabled' : ''}>Назад</button>
        <button type="button" data-events-next class="${BTN}" ${f.offset + PAGE_SIZE >= eventsState.total ? 'disabled' : ''}>Вперёд</button>
      </div>
    </div>`;

    const alertBanner = f.alert_id ? `<div class="flex items-center justify-between gap-2 flex-wrap rounded-xl border border-line bg-info-soft px-3.5 py-2.5 text-xs text-info">
      <div class="flex items-center gap-2 min-w-0">
        ${icon('alert', 'h-4 w-4 shrink-0')}
        <span class="truncate">События инцидента <span class="font-mono">#${esc(f.alert_id)}</span>${f.alert_label ? `: <strong class="text-ink font-medium">${esc(f.alert_label)}</strong>` : ''}</span>
      </div>
      <div class="flex items-center gap-3 shrink-0">
        <button type="button" data-nav="alerts" class="text-ink underline btn-press">К инцидентам</button>
        <button type="button" data-events-clear-alert class="text-ink underline btn-press">Показать все события</button>
      </div>
    </div>` : '';

    return `<div class="space-y-3">
      <div class="text-xl font-bold text-ink">Лента событий</div>
      ${alertBanner}
      ${filterBar}
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${list}
      ${pager}
    </div>`;
  }

  // ---------- Инциденты ----------

  function renderAlerts() {
    const f = alertsState.filter;
    const c = alertsState.counts;
    const pill = (id, label, n) => {
      const active = f.status === id;
      const cls = active ? 'bg-brand text-on-accent font-bold' : 'border border-line bg-soft text-muted';
      return `<button type="button" data-alert-status="${id}" class="min-h-10 inline-flex items-center rounded-lg px-3 text-xs btn-press ${cls}">${esc(label)}${n != null ? ` (${fmtNum(n)})` : ''}</button>`;
    };
    const nodeOptions = ['<option value="">Все ноды</option>']
      .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${String(f.server_id) === String(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    const sevOptions = ['<option value="">Любая критичность</option>']
      .concat(Object.keys(SEV_LABEL).map((s) => `<option value="${s}" ${f.severity === s ? 'selected' : ''}>${esc(SEV_LABEL[s])}</option>`)).join('');

    const sshBar = !ctx.readOnly && f.status === 'open' && alertsState.sshSummary
      ? `<div class="bg-card border border-line rounded-2xl p-4 flex items-center gap-3 flex-wrap" style="border-left:3px solid var(--color-warn);">
        <div class="min-w-0 flex-1">
          <div class="text-sm font-semibold text-ink">Перебор SSH</div>
          <div class="text-xs text-muted mt-0.5">${fmtNum(alertsState.sshSummary.alerts)} открытых · ${fmtNum(alertsState.sshSummary.ips)} уникальных IP · нод: ${fmtNum(alertsState.sshSummary.nodes)}</div>
        </div>
        <button type="button" data-respond-all-ssh class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Реагировать на все и закрыть</button>
      </div>`
      : '';

    const selCount = selectedAlerts.size;
    const selBar = !ctx.readOnly && selCount > 0
      ? `<div class="bg-card border border-line rounded-2xl p-3 flex items-center gap-2 flex-wrap">
        <span class="text-sm text-ink">Выбрано: <span class="font-mono tabular-nums">${fmtNum(selCount)}</span></span>
        <button type="button" data-respond-selected class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Реагировать и закрыть</button>
        <button type="button" data-bulk-resolve-selected class="${BTN}">Закрыть без реагирования</button>
        <button type="button" data-alerts-clear-selection class="${BTN}">Снять выбор</button>
      </div>`
      : '';

    const filterBar = `<div class="flex items-center gap-2 flex-wrap">
      ${pill('open', 'Открытые', c.open)}
      ${pill('ack', 'Подтверждённые', c.ack)}
      ${pill('resolved', 'Решённые', c.resolved)}
      ${pill('all', 'Все', null)}
      <select data-af="severity" class="${INPUT_CLS}" style="width:auto;">${sevOptions}</select>
      <select data-af="server_id" class="${INPUT_CLS}" style="width:auto;">${nodeOptions}</select>
      ${ctx.readOnly ? '' : `<button type="button" data-alerts-resolve-all class="${BTN}" ${c.open === 0 ? 'disabled' : ''}>Отметить открытые как решённые</button>`}
    </div>`;

    const card = (a) => {
      const blocked = a.src_ip && isIpBlocked(a.src_ip, a.server_id);
      const mitre = a.mitre || a.mitre_technique || a.technique || '';
      const sevColor = { critical: 'var(--color-bad)', high: 'var(--color-warn)', medium: 'var(--color-info)', low: 'var(--color-faint)', info: 'var(--color-faint)' }[String(a.severity || 'info').toLowerCase()] || 'var(--color-faint)';
      const actions = [];
      const canRespond = !ctx.readOnly && a.rule_id === 'ssh_bruteforce' && a.src_ip && a.status !== 'resolved';
      if (!ctx.readOnly) {
        if (canRespond) actions.push(`<button type="button" data-alert-respond="${Number(a.id)}" class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Заблокировать и закрыть</button>`);
        if (a.status === 'open') actions.push(`<button type="button" data-alert-ack="${Number(a.id)}" class="${BTN}">В работу</button>`);
        if (a.status !== 'resolved') actions.push(`<button type="button" data-alert-resolve="${Number(a.id)}" class="${BTN}">Решён</button>`);
        if (a.status === 'resolved') actions.push(`<button type="button" data-alert-reopen="${Number(a.id)}" class="${BTN}">Переоткрыть</button>`);
        if (a.src_ip && !blocked) actions.push(`<button type="button" data-block-ip="${esc(a.src_ip)}" data-block-server="${Number(a.server_id)}" class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Заблокировать IP</button>`);
        if (a.src_ip && blocked) actions.push(`<button type="button" data-unblock-ip="${esc(a.src_ip)}" data-unblock-server="${Number(a.server_id)}" class="${BTN}">Разблокировать</button>`);
        if (a.src_ip) actions.push(`<button type="button" data-kill-ssh="${esc(a.src_ip)}" data-kill-server="${Number(a.server_id)}" class="${BTN}">Сбросить SSH-сессии</button>`);
        if (num(a.pid) > 1) actions.push(`<button type="button" data-kill-pid="${num(a.pid)}" data-kill-server="${Number(a.server_id)}" class="${BTN_BAD}">${icon('zap', 'h-4 w-4')}Убить процесс</button>`);
        actions.push(`<button type="button" data-alert-exclude="${Number(a.id)}" class="${BTN}">В исключения</button>`);
      }
      actions.push(`<button type="button" data-alert-events="${Number(a.id)}" data-alert-server="${Number(a.server_id)}" data-alert-ip="${esc(a.src_ip || '')}" class="${BTN}">${icon('eye', 'h-4 w-4')}Показать события</button>`);

      const history = Array.isArray(a.responses) && a.responses.length
        ? `<div class="mt-2 space-y-1">${a.responses.slice(0, 3).map((r) => `<div class="text-xs text-faint">✓ ${esc(r.action)} <span class="text-faint">— ${esc(r.actor)}, ${fmtTimeShort(r.created_at)}</span></div>`).join('')}</div>`
        : '';

      return `<div class="bg-card border border-line rounded-2xl p-4" style="border-left:3px solid ${sevColor};">
        <div class="flex items-center gap-2 flex-wrap">
          ${!ctx.readOnly && canRespond ? `<input type="checkbox" data-alert-select="${Number(a.id)}" ${selectedAlerts.has(Number(a.id)) ? 'checked' : ''} class="w-4 h-4 shrink-0" aria-label="Выбрать инцидент" />` : ''}
          ${sevBadge(a.severity)}
          <span class="text-sm font-semibold text-ink">${esc(a.title || 'Инцидент')}</span>
          <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${a.status === 'resolved' ? 'bg-ok-soft text-ok' : a.status === 'ack' ? 'bg-info-soft text-info' : 'bg-bad-soft text-bad'}">${esc(ALERT_STATUS_LABEL[a.status] || a.status || '')}</span>
          ${mitre ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-warn-soft text-warn font-mono">${esc(mitre)}</span>` : ''}
          ${blocked ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-bad-soft text-bad">IP заблокирован</span>' : ''}
          ${a.notified_tg || a.telegram_sent || a.notified ? '<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info">Telegram</span>' : ''}
        </div>
        ${a.description ? `<div class="mt-2 text-sm text-muted">${esc(a.description)}</div>` : ''}
        <div class="mt-2 flex items-center gap-3 flex-wrap text-xs text-faint">
          <span>Нода: <span class="text-muted">${esc(a.server_name || nodeName(a.server_id))}</span></span>
          ${a.src_ip ? `<span>IP: <button type="button" data-filter-ip="${esc(a.src_ip)}" class="font-mono text-info btn-press">${esc(a.src_ip)}</button></span>` : ''}
          ${a.username ? `<span>Пользователь: <span class="text-muted">${esc(evOr(a, 'username'))}</span></span>` : ''}
          ${a.process_name ? `<span>Процесс: <span class="font-mono text-muted">${esc(a.process_name)}</span>${num(a.pid) > 1 ? ` (PID ${num(a.pid)})` : ''}</span>` : ''}
          <span>Событий: <span class="font-mono tabular-nums text-muted">${fmtNum(a.event_count)}</span></span>
        </div>
        <div class="mt-1 text-xs text-faint">Первое: ${fmtTimeShort(a.first_seen_at || a.first_seen)} · последнее: ${fmtTimeShort(a.last_seen_at || a.last_seen)}</div>
        ${history}
        <div class="mt-3 flex items-center gap-2 flex-wrap">${actions.join('')}</div>
      </div>`;
    };

    const page = Math.floor(f.offset / PAGE_SIZE) + 1;
    const pages = Math.max(1, Math.ceil(alertsState.total / PAGE_SIZE));
    const list = alertsState.alerts.length === 0
      ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${alertsState.loaded ? 'Инциденты не найдены' : 'Загрузка инцидентов…'}</div>`
      : `<div class="space-y-3">${alertsState.alerts.map(card).join('')}</div>`;

    return `<div class="space-y-4">
      <div class="text-xl font-bold text-ink">Инциденты безопасности</div>
      ${sshBar}
      ${selBar}
      ${filterBar}
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${list}
      <div class="flex items-center justify-between flex-wrap gap-2">
        <div class="text-xs text-muted">Всего: <span class="font-mono tabular-nums">${fmtNum(alertsState.total)}</span> · страница ${page} из ${pages}</div>
        <div class="flex items-center gap-2">
          <button type="button" data-alerts-prev class="${BTN}" ${f.offset <= 0 ? 'disabled' : ''}>Назад</button>
          <button type="button" data-alerts-next class="${BTN}" ${f.offset + PAGE_SIZE >= alertsState.total ? 'disabled' : ''}>Вперёд</button>
        </div>
      </div>
    </div>`;
  }

  function evOr(obj, key) {
    return obj?.[key] ?? '';
  }

  // ---------- Ноды ----------

  function renderNodes() {
    const rows = nodes;
    const card = (n) => {
      const st = n.installed ? (n.status || 'stopped') : 'not_installed';
      const err = n.last_error ? `<div class="mt-2 bg-bad-soft text-bad rounded-xl p-3 text-xs break-all">${esc(n.last_error)}</div>` : '';
      const modules = Array.isArray(n.modules) ? n.modules : [];
      const busyKey = `node-${n.server_id}`;
      const dis = isBusy(busyKey) ? 'disabled' : '';
      const btns = ctx.readOnly ? '' : `<div class="mt-3 flex items-center gap-2 flex-wrap">
        <button type="button" data-node-install="${Number(n.server_id)}" class="${n.installed ? BTN : BTN_PRIMARY}" ${dis}>${n.installed ? 'Переустановить' : 'Установить'}</button>
        ${n.installed ? `<button type="button" data-node-sync="${Number(n.server_id)}" class="${BTN}" ${dis}>${icon('refresh', 'h-4 w-4')}Синхронизировать</button>` : ''}
        ${n.installed ? `<button type="button" data-node-logs="${Number(n.server_id)}" class="${BTN}" ${dis}>${icon('logs', 'h-4 w-4')}Журнал агента</button>` : ''}
        ${n.installed ? `<button type="button" data-node-remove="${Number(n.server_id)}" class="${BTN_BAD}" ${dis}>${icon('trash', 'h-4 w-4')}Удалить агента</button>` : ''}
      </div>`;
      const readOnlyBtns = ctx.readOnly && n.installed ? `<div class="mt-3 flex items-center gap-2 flex-wrap">
        <button type="button" data-node-logs="${Number(n.server_id)}" class="${BTN}">${icon('logs', 'h-4 w-4')}Журнал агента</button>
      </div>` : '';
      return `<div class="bg-card border border-line rounded-2xl p-4">
        <div class="flex items-center justify-between gap-2 flex-wrap">
          <div class="min-w-0">
            <div class="text-sm font-semibold text-ink truncate">${esc(n.name || n.host || `Нода #${n.server_id}`)}</div>
            <div class="text-xs text-faint font-mono truncate">${esc(n.host || '')}</div>
          </div>
          <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${NODE_STATUS_CLASS[st] || NODE_STATUS_CLASS.not_installed}">${esc(NODE_STATUS_LABEL[st] || st)}</span>
        </div>
        <div class="mt-2 flex items-center gap-2 flex-wrap text-xs">
          ${n.installed && n.auditd_mode ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium ${n.auditd_mode === 'active' ? 'bg-ok-soft text-ok' : 'bg-warn-soft text-warn'}">auditd: ${n.auditd_mode === 'active' ? 'активен' : 'fallback /proc'}</span>` : ''}
          ${n.installed && n.firewall_backend ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium bg-info-soft text-info">${esc(n.firewall_backend)}</span>` : ''}
          ${n.installed && n.agent_version ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium bg-soft text-muted font-mono">v${esc(n.agent_version)}</span>` : ''}
          ${modules.map((m) => `<span class="inline-flex items-center rounded-lg px-2 py-0.5 font-medium bg-accent-soft text-accent">${esc(catLabel(m) === m ? m : catLabel(m))}</span>`).join('')}
        </div>
        ${n.installed ? `<div class="mt-2 flex items-center gap-3 flex-wrap text-xs text-faint">
          <span>Событий: <span class="font-mono tabular-nums text-muted">${fmtNum(n.events_total)}</span></span>
          <span>Инциденты: <span class="font-mono tabular-nums ${num(n.open_alerts) > 0 ? 'text-warn' : 'text-muted'}">${fmtNum(n.open_alerts)}</span></span>
          <span>Блокировки: <span class="font-mono tabular-nums text-muted">${fmtNum(n.active_blocks)}</span></span>
          <span>Синхронизация: <span class="text-muted">${fmtAgo(n.last_sync_at)}</span></span>
        </div>` : ''}
        ${err}
        ${btns}${readOnlyBtns}
      </div>`;
    };

    return `<div class="space-y-4">
      <div>
        <div class="text-xl font-bold text-ink">Ноды и агенты</div>
        <div class="text-xs text-muted mt-1">Установка и состояние агентов Сирены на серверах панели</div>
      </div>
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${rows.length === 0
        ? `<div class="bg-card border border-line rounded-2xl p-6 text-center text-sm text-muted">${loading ? 'Загрузка нод…' : 'Ноды не найдены. Добавьте серверы в панель, чтобы установить агенты.'}</div>`
        : `<div class="grid grid-cols-1 sm:grid-cols-2 gap-3">${rows.map(card).join('')}</div>`}
    </div>`;
  }

  // ---------- Реагирование и настройки ----------

  function renderResponse() {
    const nodeOptions = ['<option value="">Все ноды с Сиреной</option>']
      .concat(nodes.filter((n) => n.installed).map((n) => `<option value="${Number(n.server_id)}">${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');

    const quickBlock = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="text-sm font-semibold text-ink">Быстрая блокировка IP</div>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input data-qb="ip" placeholder="IP-адрес" class="${INPUT_CLS} font-mono" />
        <select data-qb="server_id" class="${INPUT_CLS}">${nodeOptions}</select>
        <select data-qb="duration" class="${INPUT_CLS}">
          <option value="60">1 час</option>
          <option value="1440" selected>24 часа</option>
          <option value="10080">7 дней</option>
          <option value="0">Навсегда</option>
        </select>
        <input data-qb="reason" placeholder="Причина (необязательно)" class="${INPUT_CLS}" />
      </div>
      ${ctx.readOnly ? '' : `<button type="button" data-quick-block class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Заблокировать IP</button>`}
    </div>`;

    const blockRow = (b) => {
      const expires = b.expires_at ? fmtTimeShort(b.expires_at) : 'Навсегда';
      return `<div class="flex items-center justify-between gap-2 flex-wrap border border-line rounded-xl p-3">
        <div class="min-w-0">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="font-mono text-sm text-ink">${esc(b.ip)}</span>
            <span class="text-xs text-muted">${esc(b.server_name || nodeName(b.server_id))}</span>
            ${b.backend ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info">${esc(b.backend)}</span>` : ''}
          </div>
          <div class="mt-1 text-xs text-faint">
            ${b.reason ? `${esc(b.reason)} · ` : ''}Истекает: ${esc(expires)} · создана ${fmtTimeShort(b.created_at)}
          </div>
        </div>
        ${ctx.readOnly ? '' : `<button type="button" data-unblock-ip="${esc(b.ip)}" data-unblock-server="${Number(b.server_id)}" class="${BTN}" ${isBusy(`unblock-${b.ip}-${b.server_id}`) ? 'disabled' : ''}>Разблокировать</button>`}
      </div>`;
    };

    const blocksHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="text-sm font-semibold text-ink">Активные блокировки IP <span class="font-mono tabular-nums text-muted">(${blocks.length})</span></div>
      <div class="mt-3 space-y-2">
        ${blocks.length === 0 ? '<div class="text-xs text-faint">Активных блокировок нет</div>' : blocks.map(blockRow).join('')}
      </div>
    </div>`;

    const exRow = (ex) => {
      const conds = [
        ex.server_id ? `нода: ${ex.server_name || nodeName(ex.server_id)}` : 'все ноды',
        ex.rule_id ? `правило: ${ex.rule_id}` : '',
        ex.category ? `категория: ${catLabel(ex.category)}` : '',
        ex.event_type ? `тип: ${ex.event_type}` : '',
        ex.src_ip ? `IP: ${ex.src_ip}` : '',
        ex.username ? `пользователь: ${ex.username}` : '',
        ex.process_name ? `процесс: ${ex.process_name}` : '',
        ex.cmdline_contains ? `команда содержит: «${ex.cmdline_contains}»` : '',
        ex.file_path_contains ? `путь содержит: «${ex.file_path_contains}»` : '',
        ex.title_contains ? `заголовок содержит: «${ex.title_contains}»` : '',
      ].filter(Boolean);
      const actLabel = ex.action === 'drop_event' ? 'Отбрасывать событие' : 'Подавлять инциденты';
      return `<div class="flex items-center justify-between gap-2 flex-wrap border border-line rounded-xl p-3">
        <div class="min-w-0">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="text-sm font-medium text-ink">${esc(ex.name)}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium ${ex.enabled ? 'bg-ok-soft text-ok' : 'bg-soft text-faint'}">${ex.enabled ? 'Активно' : 'Выкл'}</span>
            <span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-info-soft text-info">${esc(actLabel)}</span>
            <span class="text-xs text-faint font-mono tabular-nums">срабатываний: ${fmtNum(ex.hit_count)}</span>
          </div>
          <div class="mt-1 text-xs text-muted break-all">${esc(conds.join(' · '))}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex items-center gap-2">
          <button type="button" data-ex-toggle="${Number(ex.id)}" data-ex-enabled="${ex.enabled ? 1 : 0}" class="${BTN}">${ex.enabled ? 'Выкл' : 'Вкл'}</button>
          <button type="button" data-ex-delete="${Number(ex.id)}" class="${BTN_BAD}">${icon('trash', 'h-4 w-4')}</button>
        </div>`}
      </div>`;
    };

    const exclusionsHtml = `<div class="bg-card border border-line rounded-2xl p-4">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <div>
          <div class="text-sm font-semibold text-ink">Исключения (ложные срабатывания) <span class="font-mono tabular-nums text-muted">(${exclusions.length})</span></div>
          <div class="text-xs text-faint mt-0.5">Подавляют легитимные действия — можно добавлять прямо из карточки инцидента или события</div>
        </div>
        ${ctx.readOnly ? '' : `<button type="button" data-ex-new class="${BTN}">+ Новое правило</button>`}
      </div>
      <div class="mt-3 space-y-2">
        ${exclusions.length === 0 ? '<div class="text-xs text-faint">Правил исключений пока нет</div>' : exclusions.map(exRow).join('')}
      </div>
    </div>`;

    const st = settings || {};
    const wlArr = Array.isArray(st.allowlist_ips) ? st.allowlist_ips : (Array.isArray(st.ip_whitelist) ? st.ip_whitelist : []);
    const wl = wlArr.join('\n');
    const tg = st.telegram_min_severity || st.telegram_notify || 'high';
    const settingsForm = `<div class="bg-card border border-line rounded-2xl p-4 space-y-3">
      <div class="text-sm font-semibold text-ink">Настройки SIEM и правила детекции</div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Интервал опроса нод (сек, 10–300)</span>
          <input data-st="poll_interval_sec" type="number" min="10" max="300" value="${num(st.poll_interval_sec, 30)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Хранение событий (дней, 1–90)</span>
          <input data-st="retention_days" type="number" min="1" max="90" value="${num(st.retention_days, 14)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Лимит записей событий</span>
          <input data-st="max_events" type="number" min="5000" step="5000" value="${num(st.max_events ?? st.retention_max_events, 100000)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Уведомления в Telegram</span>
          <select data-st="telegram_min_severity" class="${INPUT_CLS}">
            ${Object.entries(TG_LEVEL_LABEL).map(([k, v]) => `<option value="${k}" ${tg === k ? 'selected' : ''}>${esc(v)}</option>`).join('')}
          </select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Порог SSH brute-force (попыток за 10 мин)</span>
          <input data-st="ssh_bruteforce_threshold" type="number" min="3" max="200" value="${num(st.ssh_bruteforce_threshold, 8)}" class="${INPUT_CLS}" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Порог сканирования портов (портов/дропов)</span>
          <input data-st="port_scan_threshold" type="number" min="5" max="500" value="${num(st.port_scan_threshold ?? st.portscan_threshold, 15)}" class="${INPUT_CLS}" />
        </label>
      </div>
      <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
        <input data-st="ignore_panel_ssh" type="checkbox" ${st.ignore_panel_ssh !== false && st.ignore_panel_ssh !== 0 ? 'checked' : ''} class="w-4 h-4" />
        Игнорировать служебный SSH-трафик самой панели
      </label>
      <label class="space-y-1 block">
        <span class="text-xs text-muted">Белый список IP (по одному на строку)</span>
        <textarea data-st="allowlist_ips" rows="4" class="${INPUT_CLS} font-mono" placeholder="203.0.113.10&#10;198.51.100.20">${esc(wl)}</textarea>
      </label>
      ${ctx.readOnly ? '' : `<button type="button" data-settings-save class="${BTN_PRIMARY}" ${isBusy('settings-save') ? 'disabled' : ''}>Сохранить настройки</button>`}
    </div>`;

    return `<div class="space-y-4">
      <div>
        <div class="text-xl font-bold text-ink">Реагирование и правила</div>
        <div class="text-xs text-muted mt-1">Активные блокировки, исключения и настройки детекции</div>
      </div>
      ${loadError ? `<div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(loadError)}</div>` : ''}
      ${quickBlock}
      ${blocksHtml}
      ${exclusionsHtml}
      ${settingsForm}
    </div>`;
  }

  // ---------- Модальные окна ----------

  function renderEventModal() {
    const ev = modals.event;
    if (!ev) return '';
    const details = (() => {
      try {
        const raw = ev.details_json;
        const obj = typeof raw === 'string' ? JSON.parse(raw) : raw;
        return obj && typeof obj === 'object' ? obj : null;
      } catch { return null; }
    })();
    const field = (label, value, mono = true) => value == null || value === '' ? '' : `<div>
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="${mono ? 'font-mono ' : ''}text-sm text-ink break-all">${esc(String(value))}</div>
    </div>`;
    const conn = ev.src_ip && (ev.dst_ip || ev.dst_port)
      ? `${ev.src_ip}${ev.src_port ? `:${ev.src_port}` : ''} → ${ev.dst_ip || ''}${ev.dst_port ? `:${ev.dst_port}` : ''}`
      : '';
    const mitre = [ev.mitre_tactic, ev.mitre_technique || ev.mitre].filter(Boolean).join(' · ');
    const resp = [];
    if (!ctx.readOnly) {
      if (ev.src_ip) {
        resp.push(`<button type="button" data-ev-block-node="${esc(ev.src_ip)}" data-ev-server="${Number(ev.server_id)}" class="${BTN_BAD}">Заблокировать IP на ноде</button>`);
        resp.push(`<button type="button" data-ev-block-all="${esc(ev.src_ip)}" class="${BTN_BAD}">Заблокировать на всех нодах</button>`);
        resp.push(`<button type="button" data-ev-kill-ssh="${esc(ev.src_ip)}" data-ev-server="${Number(ev.server_id)}" class="${BTN}">Завершить SSH-сессии IP</button>`);
      }
      if (num(ev.pid) > 1) {
        resp.push(`<button type="button" data-ev-kill-pid="${num(ev.pid)}" data-ev-server="${Number(ev.server_id)}" class="${BTN_BAD}">Завершить процесс (PID ${num(ev.pid)})</button>`);
      }
      resp.push(`<button type="button" data-ev-exclude="${Number(ev.id)}" class="${BTN}">В исключения</button>`);
    }
    if (ev.src_ip) resp.push(`<button type="button" data-ev-filter-ip="${esc(ev.src_ip)}" class="${BTN}">Фильтровать по IP</button>`);

    return modalShell(`
      ${modalHeader(ev.title || 'Событие', `${catLabel(ev.category)} · ${ev.server_name || nodeName(ev.server_id)} · ${fmtTime(evTs(ev))}`)}
      <div class="p-5 space-y-4 overflow-x-auto" style="overflow-y:auto;">
        <div class="flex items-center gap-2 flex-wrap">
          ${sevBadge(ev.severity)}
          ${catBadge(ev.category)}
          ${num(ev.count, 1) > 1 ? `<span class="inline-flex items-center rounded-lg px-2 py-0.5 text-xs font-medium bg-brand-soft text-ink">×${num(ev.count)} повторов</span>` : ''}
        </div>
        ${ev.summary ? `<div class="text-sm text-muted">${esc(ev.summary)}</div>` : ''}
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          ${field('Пользователь', ev.username)}
          ${field('Процесс', ev.process_name)}
          ${field('PID', ev.pid)}
          ${field('Файл', ev.file_path)}
          ${field('Соединение', conn)}
          ${field('MITRE ATT&CK', mitre)}
        </div>
        ${ev.cmdline ? `<div>
          <div class="text-xs text-faint">Командная строка</div>
          <pre class="mt-1 font-mono text-xs text-ink bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;">${esc(ev.cmdline)}</pre>
        </div>` : ''}
        ${details ? `<div>
          <div class="text-xs text-faint">Детали</div>
          <pre class="mt-1 font-mono text-xs text-ink bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;">${esc(JSON.stringify(details, null, 2))}</pre>
        </div>` : ''}
        ${ev.raw_log || ev.raw ? `<div>
          <div class="text-xs text-faint">Сырой журнал</div>
          <pre class="mt-1 font-mono text-xs text-muted bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;max-height:12rem;overflow:auto;">${esc(ev.raw_log || ev.raw)}</pre>
        </div>` : ''}
        <div class="border-t border-line pt-3">
          <div class="text-xs text-faint">Активное реагирование</div>
          <div class="mt-2 flex items-center gap-2 flex-wrap">${resp.join('') || '<span class="text-xs text-faint">Нет доступных действий</span>'}</div>
        </div>
      </div>
    `, { maxWidth: '46rem' });
  }

  function renderBlockIpModal() {
    const m = modals.blockIp;
    if (!m) return '';
    const nodeOptions = [`<option value="" ${m.allNodes ? 'selected' : ''}>Все ноды с Сиреной</option>`]
      .concat(nodes.filter((n) => n.installed).map((n) => `<option value="${Number(n.server_id)}" ${!m.allNodes && Number(m.serverId) === Number(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    return modalShell(`
      ${modalHeader(`Заблокировать ${m.ip}`, 'Активное реагирование — блокировка через nftables/iptables')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Где блокировать</span>
          <select data-bm="target" class="${INPUT_CLS}">${nodeOptions}</select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Срок блокировки</span>
          <select data-bm="duration" class="${INPUT_CLS}">
            <option value="60">1 час</option>
            <option value="1440" selected>24 часа</option>
            <option value="10080">7 дней</option>
            <option value="0">Навсегда</option>
          </select>
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Причина</span>
          <input data-bm="reason" value="${esc(m.reason || '')}" placeholder="Например: SSH brute-force" class="${INPUT_CLS}" />
        </label>
        <div class="flex items-center gap-2 pt-1 flex-wrap">
          <button type="button" data-bm-submit class="${BTN_BAD}" ${isBusy('block-ip') ? 'disabled' : ''}>${icon('ban', 'h-4 w-4')}Заблокировать</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '28rem' });
  }

  function renderLogsModal() {
    const m = modals.logs;
    if (!m) return '';
    const body = logsData.loading
      ? '<div class="text-sm text-muted p-3">Загрузка журнала…</div>'
      : `<pre class="font-mono text-xs text-muted bg-paper border border-line rounded-xl p-3 break-all" style="white-space:pre-wrap;max-height:55vh;overflow:auto;">${esc(logsData.text || 'Журнал пуст')}</pre>`;
    return modalShell(`
      ${modalHeader(`Журнал агента — ${m.name}`, 'Последние строки журнала агента Сирены на ноде')}
      <div class="p-5" style="overflow-y:auto;">${body}</div>
    `, { maxWidth: '46rem' });
  }

  function renderInstallModal() {
    const m = modals.install;
    if (!m) return '';
    const checks = MODULES.map((mod) => `
      <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
        <input type="checkbox" data-im-module="${mod.key}" checked class="w-4 h-4" />
        ${esc(mod.label)}
      </label>`).join('');
    return modalShell(`
      ${modalHeader(`${m.reinstall ? 'Переустановить' : 'Установить'} агента — ${m.name}`, 'Агент Сирены собирает аудит ноды и передаёт события в панель')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <div class="text-xs text-muted">Модули сбора событий:</div>
        <div class="space-y-2">${checks}</div>
        <div class="flex items-center gap-2 pt-1 flex-wrap">
          <button type="button" data-im-submit="${Number(m.serverId)}" class="${BTN_PRIMARY}" ${isBusy('install') ? 'disabled' : ''}>${m.reinstall ? 'Переустановить' : 'Установить'}</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '28rem' });
  }

  function renderExclusionModal() {
    const m = modals.exclusion;
    if (!m) return '';
    const nodeOptions = [`<option value="" ${!m.server_id ? 'selected' : ''}>Все ноды</option>`]
      .concat(nodes.map((n) => `<option value="${Number(n.server_id)}" ${Number(m.server_id) === Number(n.server_id) ? 'selected' : ''}>${esc(n.name || n.host || `#${n.server_id}`)}</option>`)).join('');
    const catOptions = [`<option value="">Любая категория</option>`]
      .concat(Object.entries(CAT_LABEL).map(([k, v]) => `<option value="${k}" ${m.category === k ? 'selected' : ''}>${esc(v)}</option>`)).join('');
    return modalShell(`
      ${modalHeader('Добавить правило исключения', 'Легитимные действия больше не будут создавать ложные инциденты')}
      <div class="p-5 space-y-3" style="overflow-y:auto;">
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Название правила</span>
          <input data-exm="name" value="${esc(m.name || '')}" placeholder="Например: Плановый бэкап или скрипт деплоя" class="${INPUT_CLS}" />
        </label>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Действие</span>
            <select data-exm="action" class="${INPUT_CLS}">
              <option value="suppress_alerts" ${m.action !== 'drop_event' ? 'selected' : ''}>Подавлять инциденты (оставить в ленте)</option>
              <option value="drop_event" ${m.action === 'drop_event' ? 'selected' : ''}>Полностью игнорировать событие</option>
            </select>
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Нода</span>
            <select data-exm="server_id" class="${INPUT_CLS}">${nodeOptions}</select>
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Категория</span>
            <select data-exm="category" class="${INPUT_CLS}">${catOptions}</select>
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">ID правила корреляции</span>
            <input data-exm="rule_id" value="${esc(m.rule_id || '')}" placeholder="new_listen_port, docker_exec_alert…" class="${INPUT_CLS} font-mono" />
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Тип события</span>
            <input data-exm="event_type" value="${esc(m.event_type || '')}" placeholder="listen_added, sudo_exec…" class="${INPUT_CLS} font-mono" />
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">IP-адрес источника</span>
            <input data-exm="src_ip" value="${esc(m.src_ip || '')}" placeholder="Оставьте пустым для любого IP" class="${INPUT_CLS} font-mono" />
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Пользователь</span>
            <input data-exm="username" value="${esc(m.username || '')}" placeholder="root, www-data…" class="${INPUT_CLS} font-mono" />
          </label>
          <label class="space-y-1 block">
            <span class="text-xs text-muted">Процесс</span>
            <input data-exm="process_name" value="${esc(m.process_name || '')}" placeholder="sshd, dockerd, nginx…" class="${INPUT_CLS} font-mono" />
          </label>
        </div>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Команда / описание содержит</span>
          <input data-exm="cmdline_contains" value="${esc(m.cmdline_contains || '')}" placeholder="Подстрока в cmdline или описании" class="${INPUT_CLS} font-mono" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Путь к файлу содержит</span>
          <input data-exm="file_path_contains" value="${esc(m.file_path_contains || '')}" placeholder="/etc/systemd/system/my-app.service" class="${INPUT_CLS} font-mono" />
        </label>
        <label class="space-y-1 block">
          <span class="text-xs text-muted">Заголовок содержит</span>
          <input data-exm="title_contains" value="${esc(m.title_contains || '')}" placeholder="Подстрока в заголовке" class="${INPUT_CLS}" />
        </label>
        <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
          <input data-exm="resolve_matching" type="checkbox" checked class="w-4 h-4" />
          Сразу закрыть совпадающие открытые инциденты
        </label>
        <div class="flex items-center gap-2 pt-1 flex-wrap">
          <button type="button" data-exm-submit class="${BTN_PRIMARY}" ${isBusy('ex-save') ? 'disabled' : ''}>Сохранить исключение</button>
          <button type="button" data-modal-close class="${BTN}">Отмена</button>
        </div>
      </div>
    `, { maxWidth: '40rem' });
  }

  function renderMassModal() {
    const m = modals.mass;
    if (!m) return '';

    if (m.phase === 'loading') {
      return modalShell(`
        ${modalHeader('Массовое реагирование', 'Подготовка предпросмотра…')}
        <div class="p-5 text-sm text-muted">Проверяем инциденты, ноды и текущие блокировки…</div>
      `, { maxWidth: '36rem' });
    }

    if (m.phase === 'error') {
      return modalShell(`
        ${modalHeader('Массовое реагирование', 'Ошибка')}
        <div class="p-5 space-y-3">
          <div class="bg-bad-soft text-bad rounded-xl p-3 text-sm">${esc(m.error || 'Операция не удалась')}</div>
          <div class="flex items-center gap-2"><button type="button" data-modal-close class="${BTN}">Закрыть</button></div>
        </div>
      `, { maxWidth: '36rem' });
    }

    if (m.phase === 'form' && m.preview) {
      const p = m.preview;
      const stat = (label, value, cls = 'text-ink') => `<div class="bg-soft border border-line rounded-xl px-3 py-2 min-w-0">
        <div class="text-xs text-faint">${esc(label)}</div>
        <div class="text-lg font-bold font-mono tabular-nums ${cls}">${fmtNum(value)}</div>
      </div>`;
      const skipped = (p.skipped || []).slice(0, 6).map((s) => `<div class="text-xs text-muted">• ${esc(s.ip || `#${s.id}`)} — ${esc(s.reason)}</div>`).join('');
      const durBtn = (value, label) => `<button type="button" data-mr-duration="${value}" class="min-h-10 inline-flex items-center rounded-lg px-3 text-xs btn-press ${m.form.duration === value ? 'bg-brand text-on-accent font-bold' : 'border border-line bg-soft text-muted'}">${esc(label)}</button>`;
      return modalShell(`
        ${modalHeader('Реагировать и закрыть', 'Блокировка источников перебора SSH с подтверждением на нодах')}
        <div class="p-5 space-y-4" style="overflow-y:auto;">
          <div class="grid grid-cols-2 md:grid-cols-4 gap-2">
            ${stat('Инцидентов', p.alerts)}
            ${stat('Уникальных IP', p.ips)}
            ${stat('Операций', p.total)}
            ${stat('Уже заблокировано', p.existing, 'text-info')}
          </div>
          ${p.skipped?.length ? `<div class="bg-warn-soft text-warn rounded-xl p-3 space-y-1">
            <div class="text-xs font-semibold">Останутся на ручную проверку: ${fmtNum(p.skipped.length)}</div>
            ${skipped}
          </div>` : ''}
          <div class="space-y-2">
            <div class="text-xs text-muted">Область действия</div>
            <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
              <input type="radio" name="mr-scope" data-mr-scope="affected" ${m.form.allNodes ? '' : 'checked'} class="w-4 h-4" />
              Только на затронутых нодах
            </label>
            <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
              <input type="radio" name="mr-scope" data-mr-scope="all" ${m.form.allNodes ? 'checked' : ''} class="w-4 h-4" />
              На всех нодах Сирены <span class="text-xs text-faint">(инцидент закроется только при подтверждении со всех нод)</span>
            </label>
          </div>
          <div class="space-y-2">
            <div class="text-xs text-muted">Срок блокировки</div>
            <div class="flex items-center gap-2 flex-wrap">${durBtn(60, '1 час')}${durBtn(1440, '24 часа')}${durBtn(10080, '7 дней')}${durBtn(0, 'Навсегда')}</div>
          </div>
          <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
            <input type="checkbox" data-mr-resolve ${m.form.resolve ? 'checked' : ''} class="w-4 h-4" />
            Закрыть успешно обработанные инциденты
          </label>
          <label class="flex items-center gap-2 text-sm text-ink cursor-pointer">
            <input type="checkbox" data-mr-resolve-existing ${m.form.resolveExisting ? 'checked' : ''} class="w-4 h-4" />
            Закрыть инциденты уже заблокированных IP
          </label>
          <div class="flex items-center gap-2 pt-1 flex-wrap">
            <button type="button" data-mr-submit class="${BTN_BAD}">${icon('ban', 'h-4 w-4')}Реагировать и закрыть</button>
            <button type="button" data-modal-close class="${BTN}">Отмена</button>
          </div>
        </div>
      `, { maxWidth: '40rem' });
    }

    if (m.phase === 'running') {
      const total = Math.max(1, num(m.progress?.total));
      const done = total - num(m.progress?.remaining, total);
      const pct = Math.round((done / total) * 100);
      return modalShell(`
        ${modalHeader('Реагирование выполняется', 'Не закрывайте окно до завершения')}
        <div class="p-5 space-y-3">
          <div class="text-sm text-muted">Обработано операций: <span class="font-mono tabular-nums text-ink">${fmtNum(done)}</span> из <span class="font-mono tabular-nums text-ink">${fmtNum(total)}</span></div>
          <div class="w-full h-2 rounded-full bg-soft overflow-hidden"><div class="h-full bg-brand" style="width:${pct}%;transition:width .3s;"></div></div>
          <div class="text-xs text-faint">Блокировки применяются на нодах по очереди и подтверждаются на каждой ноде.</div>
        </div>
      `, { maxWidth: '36rem' });
    }

    if (m.phase === 'done' && m.result) {
      const r = m.result;
      const stat = (label, value, cls = 'text-ink') => `<div class="bg-soft border border-line rounded-xl px-3 py-2 min-w-0">
        <div class="text-xs text-faint">${esc(label)}</div>
        <div class="text-lg font-bold font-mono tabular-nums ${cls}">${fmtNum(value)}</div>
      </div>`;
      const problems = [...(r.errors || []).map((e) => `• ${esc(e.name)}: ${esc(e.ip)} — ${esc(e.reason)}`),
        ...(r.review || []).slice(0, 8).map((v) => `• ${esc(v.ip || `#${v.id}`)} — ${esc(v.reason)}`)].join('\n');
      const hasFailed = (r.errors || []).length > 0;
      return modalShell(`
        ${modalHeader('Реагирование завершено', hasFailed ? 'Часть операций не удалась' : '')}
        <div class="p-5 space-y-4" style="overflow-y:auto;">
          <div class="grid grid-cols-2 md:grid-cols-4 gap-2">
            ${stat('Заблокировано', r.blocked, 'text-ok')}
            ${stat('Уже было', r.existing, 'text-info')}
            ${stat('Инцидентов закрыто', r.resolved, 'text-ok')}
            ${stat('Требуют внимания', (r.errors || []).length + (r.review || []).length, (r.errors || []).length + (r.review || []).length ? 'text-warn' : 'text-ink')}
          </div>
          ${problems ? `<div class="bg-warn-soft text-warn rounded-xl p-3 text-xs whitespace-pre-line" style="max-height:12rem;overflow-y:auto;">${problems}</div>` : ''}
          <div class="flex items-center gap-2 flex-wrap">
            ${hasFailed ? `<button type="button" data-mr-retry class="${BTN_BAD}">Повторить неудачные</button>` : ''}
            ${(r.review || []).length ? `<button type="button" data-mr-show-review class="${BTN}">Показать открытые</button>` : ''}
            <button type="button" data-modal-close class="${BTN_PRIMARY}">Готово</button>
          </div>
        </div>
      `, { maxWidth: '40rem' });
    }
    return '';
  }

  function renderModals() {
    return renderEventModal() + renderBlockIpModal() + renderLogsModal() + renderInstallModal() + renderExclusionModal() + renderMassModal();
  }

  // ---------- Рендер ----------

  function captureFocusedFilterInput() {
    const active = document.activeElement;
    if (!active || !container.contains(active)) return null;
    const key = active.dataset?.f;
    if (!['server_id', 'category', 'severity', 'src_ip', 'username', 'q'].includes(key)) return null;
    return {
      key,
      value: active.value,
      selectionStart: typeof active.selectionStart === 'number' ? active.selectionStart : null,
      selectionEnd: typeof active.selectionEnd === 'number' ? active.selectionEnd : null,
    };
  }

  function restoreFocusedFilterInput(snapshot) {
    if (!snapshot) return;
    const input = container.querySelector(`[data-f="${snapshot.key}"]`);
    if (!input) return;
    if (snapshot.value !== undefined) input.value = snapshot.value;
    input.focus?.({ preventScroll: true });
    if (snapshot.selectionStart !== null && typeof input.setSelectionRange === 'function') {
      try {
        input.setSelectionRange(snapshot.selectionStart, snapshot.selectionEnd ?? snapshot.selectionStart);
      } catch { /* noop */ }
    }
  }

  function render() {
    if (disposed) return;
    const focusedFilter = captureFocusedFilterInput();
    const body = section === 'overview' ? renderOverview()
      : section === 'events' ? renderEvents()
      : section === 'alerts' ? renderAlerts()
      : section === 'analytics' ? renderAnalytics()
      : section === 'nodes' ? renderNodes()
      : renderResponse();
    container.innerHTML = `<div class="space-y-4">
      ${renderTopbar()}
      ${body}
    </div>${renderModals()}`;
    restoreFocusedFilterInput(focusedFilter);
  }

  // ---------- Действия ----------

  function readFilterInputs() {
    const f = eventsState.filter;
    for (const key of ['server_id', 'category', 'severity', 'src_ip', 'username', 'q']) {
      const el = container.querySelector(`[data-f="${key}"]`);
      if (el) f[key] = String(el.value || '').trim();
    }
  }

  async function withBusy(key, fn) {
    if (isBusy(key)) return;
    setBusy(key, true);
    render();
    try {
      await fn();
    } catch (err) {
      if (!disposed) toast(errText(err, 'Операция не удалась'), 'error');
    } finally {
      if (!disposed) {
        setBusy(key, false);
        render();
      }
    }
  }

  async function doBlockIp(ip, serverId, allNodes, reason, durationMin) {
    const body = { ip, reason: reason || undefined, duration_min: durationMin || null };
    if (allNodes) body.all_nodes = true;
    else if (serverId) body.server_id = Number(serverId);
    const res = await apiPost(ctx, '/response/block-ip', body);
    toast(res?.message || `IP ${ip} заблокирован`, 'success');
    await loadBlocks().catch(() => {});
  }

  // ---------- Массовое реагирование ----------

  async function openMassRespond(scope) {
    const prevForm = modals.mass?.form;
    modals.mass = {
      phase: 'loading', scope,
      form: prevForm || { allNodes: false, duration: 1440, resolve: true, resolveExisting: true },
      preview: null, progress: null, result: null, error: '',
    };
    render();
    try {
      const preview = await apiPost(ctx, '/response/ssh-preview', scope);
      if (!modals.mass) return;
      modals.mass.preview = preview;
      modals.mass.phase = 'form';
    } catch (err) {
      if (modals.mass) {
        modals.mass.phase = 'error';
        modals.mass.error = errText(err, 'Не удалось подготовить реагирование');
      } else {
        toast(errText(err, 'Не удалось подготовить реагирование'), 'error');
      }
    }
    if (!disposed) render();
  }

  async function runMassSteps(retry = false) {
    const m = modals.mass;
    if (!m?.preview || m.running) return;
    m.running = true;
    m.phase = 'running';
    try {
      let first = !retry;
      for (;;) {
        const body = { token: m.preview.token };
        if (first) {
          body.duration_min = m.form.duration;
          body.resolve = m.form.resolve;
          body.resolve_existing = m.form.resolveExisting;
        }
        if (retry) body.retry = true;
        first = false; retry = false;
        const step = await apiPost(ctx, '/response/ssh-step', body);
        if (!modals.mass || modals.mass !== m) return;
        m.progress = step;
        render();
        if (!step.remaining) {
          m.result = { ...step, blocked: num(step.blocked), existing: num(step.existing), resolved: num(step.resolved) };
          m.phase = 'done';
          selectedAlerts.clear();
          void loadAlerts().then(() => { if (!disposed && !hasOpenModal()) render(); });
          void loadBlocks().catch(() => {});
          break;
        }
      }
    } catch (err) {
      if (modals.mass === m) {
        m.phase = 'error';
        m.error = errText(err, 'Операция прервана');
      }
    } finally {
      if (modals.mass === m) m.running = false;
      if (!disposed) render();
    }
  }

  async function doUnblockIp(ip, serverId) {
    await apiPost(ctx, '/response/unblock-ip', { ip, server_id: Number(serverId) });
    toast(`IP ${ip} разблокирован`, 'success');
    await loadBlocks().catch(() => {});
  }

  async function exportEvents(format) {
    await withBusy('export', async () => {
      const data = await apiFetch(ctx, `/events?${eventsQueryString(2000)}`);
      const rows = Array.isArray(data?.events) ? data.events : [];
      if (rows.length === 0) {
        toast('Нет событий для экспорта', 'info');
        return;
      }
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      if (format === 'csv') {
        downloadBlob(`sirena-events-${stamp}.csv`, toCsv(rows), 'text/csv;charset=utf-8');
      } else {
        downloadBlob(`sirena-events-${stamp}.json`, JSON.stringify(rows, null, 2), 'application/json');
      }
      toast(`Экспортировано событий: ${rows.length}`, 'success');
    });
  }

  // ---------- Обработчики событий ----------

  async function onClick(event) {
    if (disposed) return;
    const el = event.target.closest('[data-nav],[data-refresh],[data-toggle-autorefresh],[data-events-prev],[data-events-next],[data-events-reset],[data-events-clear-alert],[data-export],[data-event-open],[data-filter-ip],[data-filter-category],[data-alert-status],[data-alert-ack],[data-alert-resolve],[data-alert-reopen],[data-alert-exclude],[data-alerts-resolve-all],[data-alerts-prev],[data-alerts-next],[data-alert-events],[data-block-ip],[data-unblock-ip],[data-kill-ssh],[data-kill-pid],[data-quick-block],[data-node-install],[data-node-sync],[data-node-logs],[data-node-remove],[data-im-submit],[data-bm-submit],[data-modal-close],[data-ev-block-node],[data-ev-block-all],[data-ev-kill-ssh],[data-ev-kill-pid],[data-ev-filter-ip],[data-ev-exclude],[data-ex-new],[data-ex-toggle],[data-ex-delete],[data-exm-submit],[data-settings-save],[data-alert-respond],[data-respond-selected],[data-respond-all-ssh],[data-bulk-resolve-selected],[data-alerts-clear-selection],[data-mr-submit],[data-mr-retry],[data-mr-show-review],[data-mr-duration],[data-analytics-days],[data-analytics-source]');
    if (!el || !container.contains(el)) return;
    const d = el.dataset;

    if (d.modalClose !== undefined || el.hasAttribute('data-modal-close')) {
      closeAllModals();
      render();
      return;
    }

    if (d.nav) { navigate(d.nav); return; }
    if (el.hasAttribute('data-refresh')) { void loadSection(); return; }
    if (el.hasAttribute('data-toggle-autorefresh')) {
      autoRefresh = !autoRefresh;
      render();
      return;
    }

    if (d.analyticsDays) {
      const nextDays = num(d.analyticsDays);
      if (![1, 7, 30].includes(nextDays)) return;
      if (nextDays !== analyticsState.days) {
        analyticsState.days = nextDays;
        analyticsState.data = null;
        analyticsState.loaded = false;
        analyticsState.error = '';
        void loadSection();
      }
      return;
    }
    if (d.analyticsSource) {
      event.stopPropagation();
      openEventsWithFilter({ src_ip: d.analyticsSource });
      return;
    }

    // События: фильтры и постраничность
    if (el.hasAttribute('data-events-prev')) {
      readFilterInputs();
      eventsState.filter.offset = Math.max(0, eventsState.filter.offset - PAGE_SIZE);
      void loadSection();
      return;
    }
    if (el.hasAttribute('data-events-next')) {
      readFilterInputs();
      eventsState.filter.offset += PAGE_SIZE;
      void loadSection();
      return;
    }
    if (el.hasAttribute('data-events-reset') || el.hasAttribute('data-events-clear-alert')) {
      pendingEventsFilter = null;
      eventsState.filter = { ...EMPTY_EVENTS_FILTER };
      render();
      void loadSection();
      return;
    }
    if (d.export) { void exportEvents(d.export); return; }
    if (d.eventOpen) {
      const ev = eventsState.events.find((item) => Number(item.id) === Number(d.eventOpen));
      if (ev) {
        modals.event = ev;
        render();
      }
      return;
    }
    if (d.filterIp) {
      event.stopPropagation();
      openEventsWithFilter({ src_ip: d.filterIp });
      return;
    }
    if (d.filterCategory) {
      openEventsWithFilter({ category: d.filterCategory });
      return;
    }

    // Инциденты
    if (d.alertStatus) {
      alertsState.filter.status = d.alertStatus;
      alertsState.filter.offset = 0;
      void loadSection();
      return;
    }
    if (d.alertsPrev !== undefined || el.hasAttribute('data-alerts-prev')) {
      alertsState.filter.offset = Math.max(0, alertsState.filter.offset - PAGE_SIZE);
      void loadSection();
      return;
    }
    if (el.hasAttribute('data-alerts-next')) {
      alertsState.filter.offset += PAGE_SIZE;
      void loadSection();
      return;
    }
    if (d.alertAck) {
      await withBusy(`alert-${d.alertAck}`, async () => {
        await apiPatch(ctx, `/alerts/${d.alertAck}`, { status: 'ack' });
        toast('Инцидент переведён в работу', 'success');
        await loadAlerts();
      });
      return;
    }
    if (d.alertResolve) {
      await withBusy(`alert-${d.alertResolve}`, async () => {
        await apiPatch(ctx, `/alerts/${d.alertResolve}`, { status: 'resolved' });
        toast('Инцидент отмечен как решённый', 'success');
        await loadAlerts();
      });
      return;
    }
    if (d.alertReopen) {
      await withBusy(`alert-${d.alertReopen}`, async () => {
        await apiPatch(ctx, `/alerts/${d.alertReopen}`, { status: 'open' });
        toast('Инцидент переоткрыт', 'success');
        await loadAlerts();
      });
      return;
    }
    if (el.hasAttribute('data-alerts-resolve-all')) {
      const ok = await ctx.confirm?.({
        title: 'Отметить открытые как решённые',
        message: `Все открытые инциденты (${fmtNum(alertsState.counts.open)}) будут отмечены как решённые. Продолжить?`,
        confirmLabel: 'Отметить решёнными',
        danger: false,
      });
      if (!ok) return;
      await withBusy('bulk-resolve', async () => {
        await apiPost(ctx, '/alerts/bulk-status', { current_status: 'open', status: 'resolved' });
        toast('Открытые инциденты отмечены как решённые', 'success');
        await loadAlerts();
      });
      return;
    }

    // Массовое реагирование на переборы SSH
    if (d.alertRespond) {
      void openMassRespond({ ids: [Number(d.alertRespond)] });
      return;
    }
    if (el.hasAttribute('data-respond-selected')) {
      if (!selectedAlerts.size) return;
      void openMassRespond({ ids: [...selectedAlerts] });
      return;
    }
    if (el.hasAttribute('data-respond-all-ssh')) {
      void openMassRespond({ all_open: true });
      return;
    }
    if (el.hasAttribute('data-bulk-resolve-selected')) {
      if (!selectedAlerts.size) return;
      const ok = await ctx.confirm?.({
        title: 'Закрыть выбранные без реагирования',
        message: `Выбранные инциденты (${fmtNum(selectedAlerts.size)}) будут отмечены как решённые без блокировки IP. Продолжить?`,
        confirmLabel: 'Закрыть',
        danger: false,
      });
      if (!ok) return;
      await withBusy('bulk-resolve', async () => {
        const res = await apiPost(ctx, '/alerts/bulk-status', { ids: [...selectedAlerts], status: 'resolved' });
        toast(`Закрыто инцидентов: ${fmtNum(res?.updated)}`, 'success');
        selectedAlerts.clear();
        await loadAlerts();
      });
      return;
    }
    if (el.hasAttribute('data-alerts-clear-selection')) {
      selectedAlerts.clear();
      render();
      return;
    }
    if (d.mrDuration !== undefined) {
      if (modals.mass) {
        modals.mass.form.duration = num(d.mrDuration, 1440);
        render();
      }
      return;
    }
    if (el.hasAttribute('data-mr-submit')) {
      if (!modals.mass) return;
      void runMassSteps();
      return;
    }
    if (el.hasAttribute('data-mr-retry')) {
      if (!modals.mass) return;
      void runMassSteps(true);
      return;
    }
    if (el.hasAttribute('data-mr-show-review')) {
      closeAllModals();
      alertsState.filter.status = 'open';
      alertsState.filter.offset = 0;
      navigate('alerts');
      void loadSection();
      return;
    }
    if (d.alertEvents) {
      const aid = Number(d.alertEvents);
      const alert = alertsState.alerts.find((x) => Number(x.id) === aid)
        || (Array.isArray(overview?.recent_alerts) ? overview.recent_alerts.find((x) => Number(x.id) === aid) : null);
      const serverId = alert ? String(alert.server_id || '') : String(d.alertServer || '');
      const srcIp = alert ? String(alert.src_ip || '') : String(d.alertIp || '');
      const label = alert ? String(alert.title || '') : '';
      openEventsWithFilter({
        alert_id: String(aid),
        alert_label: label,
        server_id: serverId,
        src_ip: srcIp,
      });
      return;
    }

    // Блокировки
    if (d.blockIp) {
      event.stopPropagation();
      modals.blockIp = {
        ip: d.blockIp,
        serverId: d.blockServer ? Number(d.blockServer) : null,
        allNodes: !d.blockServer,
        reason: '',
      };
      render();
      return;
    }
    if (el.hasAttribute('data-bm-submit')) {
      const target = container.querySelector('[data-bm="target"]');
      const duration = container.querySelector('[data-bm="duration"]');
      const reason = container.querySelector('[data-bm="reason"]');
      const targetVal = target ? String(target.value) : '';
      const durationMin = duration ? num(duration.value, 1440) : 1440;
      const m = modals.blockIp;
      if (!m) return;
      await withBusy('block-ip', async () => {
        await doBlockIp(m.ip, targetVal ? Number(targetVal) : null, !targetVal, reason?.value || '', durationMin);
        modals.blockIp = null;
        if (section === 'response') await loadSection(true);
      });
      return;
    }
    if (d.unblockIp) {
      await withBusy(`unblock-${d.unblockIp}-${d.unblockServer}`, async () => {
        await doUnblockIp(d.unblockIp, d.unblockServer);
        if (section === 'response' || section === 'alerts') await loadSection(true);
      });
      return;
    }
    if (d.killSsh) {
      const ok = await ctx.confirm?.({
        title: 'Сбросить SSH-сессии',
        message: `На ноде ${nodeName(d.killServer)} будут принудительно завершены SSH-сессии с IP ${d.killSsh}. Продолжить?`,
        confirmLabel: 'Сбросить сессии',
        danger: true,
      });
      if (!ok) return;
      await withBusy('kill-ssh', async () => {
        await apiPost(ctx, '/response/kill-ssh', { server_id: Number(d.killServer), src_ip: d.killSsh });
        toast(`SSH-сессии ${d.killSsh} завершены`, 'success');
      });
      return;
    }
    if (d.killPid) {
      const ok = await ctx.confirm?.({
        title: 'Завершить процесс',
        message: `Процесс PID ${d.killPid} на ноде ${nodeName(d.killServer)} будет принудительно завершён (SIGKILL). Продолжить?`,
        confirmLabel: 'Убить процесс',
        danger: true,
      });
      if (!ok) return;
      await withBusy('kill-pid', async () => {
        await apiPost(ctx, '/response/kill-pid', { server_id: Number(d.killServer), pid: Number(d.killPid) });
        toast(`Процесс ${d.killPid} завершён`, 'success');
      });
      return;
    }
    if (el.hasAttribute('data-quick-block')) {
      const ip = String(container.querySelector('[data-qb="ip"]')?.value || '').trim();
      const serverVal = String(container.querySelector('[data-qb="server_id"]')?.value || '');
      const duration = num(container.querySelector('[data-qb="duration"]')?.value, 1440);
      const reason = String(container.querySelector('[data-qb="reason"]')?.value || '').trim();
      if (!ip) {
        toast('Укажите IP-адрес для блокировки', 'error');
        return;
      }
      await withBusy('quick-block', async () => {
        await doBlockIp(ip, serverVal ? Number(serverVal) : null, !serverVal, reason, duration);
        await loadSection(true);
      });
      return;
    }

    // Ноды
    if (d.nodeInstall) {
      const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeInstall));
      modals.install = { serverId: Number(d.nodeInstall), name: node?.name || node?.host || `#${d.nodeInstall}`, reinstall: Boolean(node?.installed) };
      render();
      return;
    }
    if (d.imSubmit) {
      const modObj = {};
      let selectedCount = 0;
      for (const input of container.querySelectorAll('[data-im-module]')) {
        const key = input.dataset.imModule;
        modObj[key] = Boolean(input.checked);
        if (input.checked) selectedCount++;
      }
      if (selectedCount === 0) {
        toast('Выберите хотя бы один модуль сбора', 'error');
        return;
      }
      await withBusy('install', async () => {
        await apiPost(ctx, `/nodes/${d.imSubmit}/install`, { modules: modObj });
        modals.install = null;
        toast('Агент установлен', 'success');
        ctx.onChanged?.();
        await loadSection(true);
      });
      return;
    }
    if (d.nodeSync) {
      await withBusy(`node-${d.nodeSync}`, async () => {
        const res = await apiPost(ctx, `/nodes/${d.nodeSync}/sync`);
        const pulled = num(res?.events_pulled ?? res?.pulled ?? res?.events);
        const newAlerts = num(res?.alerts_created ?? res?.new_alerts ?? res?.alerts);
        toast(`Синхронизация завершена: событий ${pulled}, новых инцидентов ${newAlerts}`, 'success');
        await loadSection(true);
      });
      return;
    }
    if (d.nodeLogs) {
      const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeLogs));
      modals.logs = { nodeId: Number(d.nodeLogs), name: node?.name || node?.host || `#${d.nodeLogs}` };
      logsData = { loading: true, text: '', nodeId: Number(d.nodeLogs) };
      render();
      try {
        const data = await apiFetch(ctx, `/nodes/${d.nodeLogs}/logs?lines=120`);
        if (disposed) return;
        logsData = { loading: false, text: typeof data?.logs === 'string' ? data.logs : (Array.isArray(data?.logs) ? data.logs.join('\n') : ''), nodeId: Number(d.nodeLogs) };
      } catch (err) {
        if (!disposed) logsData = { loading: false, text: errText(err, 'Не удалось загрузить журнал'), nodeId: Number(d.nodeLogs) };
      }
      if (!disposed) render();
      return;
    }
    if (d.nodeRemove) {
      const node = nodes.find((n) => Number(n.server_id) === Number(d.nodeRemove));
      const ok = await ctx.confirm?.({
        title: 'Удалить агента',
        message: `Агент Сирены будет удалён с ноды «${node?.name || d.nodeRemove}»: сбор событий и активные блокировки агента прекратятся. Продолжить?`,
        confirmLabel: 'Удалить агента',
        danger: true,
      });
      if (!ok) return;
      await withBusy(`node-${d.nodeRemove}`, async () => {
        await apiPost(ctx, `/nodes/${d.nodeRemove}/remove`);
        toast('Агент удалён с ноды', 'success');
        ctx.onChanged?.();
        await loadSection(true);
      });
      return;
    }

    // Реагирование из инспектора событий
    if (d.evBlockNode) {
      modals.event = null;
      modals.blockIp = { ip: d.evBlockNode, serverId: Number(d.evServer), allNodes: false, reason: '' };
      render();
      return;
    }
    if (d.evBlockAll) {
      modals.event = null;
      modals.blockIp = { ip: d.evBlockAll, serverId: null, allNodes: true, reason: '' };
      render();
      return;
    }
    if (d.evKillSsh) {
      const ok = await ctx.confirm?.({
        title: 'Завершить SSH-сессии',
        message: `На ноде ${nodeName(d.evServer)} будут завершены все SSH-сессии с IP ${d.evKillSsh}. Продолжить?`,
        confirmLabel: 'Завершить сессии',
        danger: true,
      });
      if (!ok) return;
      await withBusy('ev-kill-ssh', async () => {
        await apiPost(ctx, '/response/kill-ssh', { server_id: Number(d.evServer), src_ip: d.evKillSsh });
        toast(`SSH-сессии ${d.evKillSsh} завершены`, 'success');
      });
      return;
    }
    if (d.evKillPid) {
      const ok = await ctx.confirm?.({
        title: 'Завершить процесс',
        message: `Процесс PID ${d.evKillPid} на ноде ${nodeName(d.evServer)} будет принудительно завершён (SIGKILL). Продолжить?`,
        confirmLabel: 'Завершить процесс',
        danger: true,
      });
      if (!ok) return;
      await withBusy('ev-kill-pid', async () => {
        await apiPost(ctx, '/response/kill-pid', { server_id: Number(d.evServer), pid: Number(d.evKillPid) });
        toast(`Процесс ${d.evKillPid} завершён`, 'success');
      });
      return;
    }
    if (d.evFilterIp) {
      modals.event = null;
      openEventsWithFilter({ src_ip: d.evFilterIp });
      return;
    }

    // Исключения
    if (d.alertExclude) {
      const a = alertsState.alerts.find((x) => Number(x.id) === Number(d.alertExclude));
      if (a) {
        modals.exclusion = {
          name: `Исключить: ${String(a.title || 'инцидент').slice(0, 80)}`,
          action: 'suppress_alerts',
          server_id: a.server_id || '',
          rule_id: a.rule_id || '',
          category: '',
          event_type: '',
          src_ip: a.src_ip || '',
          username: a.username || '',
          process_name: a.process_name || '',
          cmdline_contains: '',
          file_path_contains: '',
          title_contains: a.title || '',
        };
        render();
      }
      return;
    }
    if (d.evExclude) {
      const ev = modals.event || eventsState.events.find((x) => Number(x.id) === Number(d.evExclude));
      if (ev) {
        modals.event = null;
        modals.exclusion = {
          name: `Исключить: ${String(ev.title || 'событие').slice(0, 80)}`,
          action: 'suppress_alerts',
          server_id: ev.server_id || '',
          rule_id: '',
          category: ev.category || '',
          event_type: ev.event_type || '',
          src_ip: ev.src_ip || '',
          username: ev.username || '',
          process_name: ev.process_name || '',
          cmdline_contains: ev.cmdline ? String(ev.cmdline).slice(0, 120) : '',
          file_path_contains: ev.file_path || '',
          title_contains: '',
        };
        render();
      }
      return;
    }
    if (el.hasAttribute('data-ex-new')) {
      modals.exclusion = { name: '', action: 'suppress_alerts', server_id: '', rule_id: '', category: '', event_type: '', src_ip: '', username: '', process_name: '', cmdline_contains: '', file_path_contains: '', title_contains: '' };
      render();
      return;
    }
    if (el.hasAttribute('data-exm-submit')) {
      const read = (k) => String(container.querySelector(`[data-exm="${k}"]`)?.value || '').trim();
      const body = {
        name: read('name') || 'Правило исключения',
        action: read('action') || 'suppress_alerts',
        server_id: read('server_id') ? Number(read('server_id')) : null,
        rule_id: read('rule_id') || null,
        category: read('category') || null,
        event_type: read('event_type') || null,
        src_ip: read('src_ip') || null,
        username: read('username') || null,
        process_name: read('process_name') || null,
        cmdline_contains: read('cmdline_contains') || null,
        file_path_contains: read('file_path_contains') || null,
        title_contains: read('title_contains') || null,
        resolve_matching: Boolean(container.querySelector('[data-exm="resolve_matching"]')?.checked),
      };
      await withBusy('ex-save', async () => {
        const res = await apiPost(ctx, '/exclusions', body);
        modals.exclusion = null;
        const closed = num(res?.resolved_alerts);
        toast(closed > 0 ? `Исключение добавлено, закрыто инцидентов: ${closed}` : 'Правило исключения добавлено', 'success');
        await loadExclusions();
        await loadSection(true);
      });
      return;
    }
    if (d.exToggle) {
      const nextEnabled = d.exEnabled === '1' ? false : true;
      await withBusy(`ex-${d.exToggle}`, async () => {
        await apiPatch(ctx, `/exclusions/${d.exToggle}`, { enabled: nextEnabled });
        toast(nextEnabled ? 'Правило включено' : 'Правило выключено', 'info');
        await loadExclusions();
      });
      return;
    }
    if (d.exDelete) {
      const ok = await ctx.confirm?.({ title: 'Удалить исключение', message: 'Удалить это правило исключения?', confirmLabel: 'Удалить', danger: true });
      if (!ok) return;
      await withBusy(`ex-${d.exDelete}`, async () => {
        await apiFetch(ctx, `/exclusions/${d.exDelete}`, { method: 'DELETE' });
        toast('Исключение удалено', 'info');
        await loadExclusions();
      });
      return;
    }

    // Настройки
    if (el.hasAttribute('data-settings-save')) {
      const read = (key) => container.querySelector(`[data-st="${key}"]`);
      const clampNum = (v, min, max) => Math.max(min, Math.min(max, num(v, min)));
      const whitelistRaw = String(read('allowlist_ips')?.value || '');
      const body = {
        poll_interval_sec: clampNum(read('poll_interval_sec')?.value, 10, 300),
        retention_days: clampNum(read('retention_days')?.value, 1, 90),
        max_events: Math.max(5000, num(read('max_events')?.value, 100000)),
        telegram_min_severity: String(read('telegram_min_severity')?.value || 'high'),
        ssh_bruteforce_threshold: clampNum(read('ssh_bruteforce_threshold')?.value, 3, 200),
        port_scan_threshold: clampNum(read('port_scan_threshold')?.value, 5, 500),
        ignore_panel_ssh: Boolean(read('ignore_panel_ssh')?.checked),
        allowlist_ips: whitelistRaw.split('\n').map((line) => line.trim()).filter(Boolean),
      };
      await withBusy('settings-save', async () => {
        const saved = await apiFetch(ctx, '/settings', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        settings = saved && typeof saved === 'object' ? saved : { ...(settings || {}), ...body };
        if (saved?.failed_nodes?.length) {
          toast(`Настройки сохранены в панели, но не применены на нодах: ${saved.failed_nodes.join(', ')}. Повторите сохранение.`, 'error');
        } else {
          toast('Настройки сохранены', 'success');
        }
      });
      return;
    }
  }

  function onChange(event) {
    if (disposed) return;
    const el = event.target;
    if (!(el instanceof HTMLElement)) return;
    if (el.dataset?.f !== undefined && el.hasAttribute('data-f')) {
      const prevServerId = eventsState.filter.server_id;
      readFilterInputs();
      if (el.dataset.f === 'server_id' && eventsState.filter.alert_id && eventsState.filter.server_id !== prevServerId) {
        eventsState.filter.alert_id = '';
        eventsState.filter.alert_label = '';
        pendingEventsFilter = null;
        render();
      }
      eventsState.filter.offset = 0;
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-af')) {
      const key = el.dataset.af;
      alertsState.filter[key] = String(el.value || '');
      alertsState.filter.offset = 0;
      void loadSection(true);
      return;
    }
    if (el.hasAttribute?.('data-alert-select')) {
      const id = Number(el.dataset.alertSelect);
      if (el.checked) selectedAlerts.add(id); else selectedAlerts.delete(id);
      render();
      return;
    }
    if (el.hasAttribute?.('data-mr-scope')) {
      if (modals.mass && modals.mass.phase === 'form') {
        const allNodes = el.dataset.mrScope === 'all';
        if (modals.mass.form.allNodes !== allNodes) {
          modals.mass.form.allNodes = allNodes;
          void openMassRespond({ ...modals.mass.scope, all_nodes: allNodes });
        }
      }
      return;
    }
    if (el.hasAttribute?.('data-mr-resolve')) {
      if (modals.mass) modals.mass.form.resolve = Boolean(el.checked);
      return;
    }
    if (el.hasAttribute?.('data-mr-resolve-existing')) {
      if (modals.mass) modals.mass.form.resolveExisting = Boolean(el.checked);
    }
  }

  function onInputDebounced(event) {
    if (disposed) return;
    const el = event.target;
    if (!(el instanceof HTMLElement) || !el.hasAttribute?.('data-f')) return;
    if (el.tagName !== 'INPUT') return;
    clearTimeout(onInputDebounced.timer);
    onInputDebounced.timer = setTimeout(() => {
      if (disposed) return;
      readFilterInputs();
      eventsState.filter.offset = 0;
      void loadSection(true);
    }, 500);
  }

  function onKeydown(event) {
    if (event.key !== 'Escape') return;
    if (hasOpenModal()) {
      closeAllModals();
      render();
    }
  }

  function onBackdropClick(event) {
    if (disposed) return;
    const backdrop = event.target.closest?.('[data-modal-backdrop]');
    if (backdrop && event.target === backdrop) {
      closeAllModals();
      render();
    }
  }

  // ---------- Инициализация ----------

  const clickHandler = (e) => { void onClick(e); };
  container.addEventListener('click', clickHandler);
  container.addEventListener('click', onBackdropClick);
  container.addEventListener('change', onChange);
  container.addEventListener('input', onInputDebounced);
  document.addEventListener('keydown', onKeydown);

  render();
  void loadSection();
  if (!nodes.length) void loadNodesQuiet().then(() => { if (!disposed) render(); });
  void loadBlocks().catch(() => {});

  const timer = setInterval(() => {
    const hasModal = hasOpenModal();
    if (!disposed && autoRefresh && !hasModal) void loadSection(true);
  }, POLL_MS);

  return () => {
    disposed = true;
    clearInterval(timer);
    clearTimeout(onInputDebounced.timer);
    container.removeEventListener('click', clickHandler);
    container.removeEventListener('click', onBackdropClick);
    container.removeEventListener('change', onChange);
    container.removeEventListener('input', onInputDebounced);
    document.removeEventListener('keydown', onKeydown);
    container.innerHTML = '';
  };
}
