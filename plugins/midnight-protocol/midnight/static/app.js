// Midnight Protocol 2.0 — каркас SPA: роутер, авторизация, палитра, тосты.

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function toast(message, kind = '') {
  const box = document.getElementById('toasts');
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = message;
  box.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

export async function copyText(text, label = 'Скопировано') {
  try {
    await navigator.clipboard.writeText(text);
    toast(label, 'ok');
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    toast(label, 'ok');
  }
}

export function copyButton(getText, label) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'sec sm';
  btn.textContent = 'Копировать';
  btn.onclick = () => copyText(typeof getText === 'function' ? getText() : getText, label);
  return btn;
}

export async function api(path, options = {}) {
  const resp = await fetch(path, options);
  let data = null;
  const text = await resp.text();
  try { data = JSON.parse(text); } catch { data = null; }
  if (!resp.ok) {
    throw new Error((data && data.error) || `Ошибка ${resp.status}`);
  }
  return data;
}

export async function apiPost(path, payload) {
  return api(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function el(html) {
  const tpl = document.createElement('template');
  tpl.innerHTML = html.trim();
  return tpl.content.firstElementChild;
}

export function download(filename, content, type = 'application/json') {
  const blob = content instanceof Blob ? content : new Blob([content], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

export function loading(node, text = 'Выполняется…') {
  node.innerHTML = `<span class="spinner"></span>${esc(text)}`;
}

export function gradeClass(grade) {
  if (!grade) return 'mid';
  if (grade.startsWith('A')) return 'good';
  if (grade === 'B' || grade === 'C') return 'mid';
  return 'low';
}

// --- Определение типа индикатора (для палитры и OSINT) ----------------------

export function detectIndicator(value) {
  const v = value.trim();
  if (!v) return null;
  if (/^[a-fA-F0-9]{64}$/.test(v)) return { type: 'sha256', label: 'SHA-256' };
  if (/^[a-fA-F0-9]{40}$/.test(v)) return { type: 'sha1', label: 'SHA-1' };
  if (/^[a-fA-F0-9]{32}$/.test(v)) return { type: 'md5', label: 'MD5' };
  if (/^\d{1,5}$/.test(v) && +v <= 65535) return { type: 'port', label: `порт ${v}` };
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)) return { type: 'ipv4', label: 'IPv4' };
  if (/^[0-9a-fA-F:]+$/.test(v) && v.includes(':') && v.length >= 3) return { type: 'ipv6', label: 'IPv6' };
  if (/^https?:\/\//i.test(v)) return { type: 'url', label: 'URL' };
  if (/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(v.replace(/\.$/, ''))) return { type: 'domain', label: 'домен' };
  return null;
}

// --- Реестр инструментов ----------------------------------------------------

export const TOOLS = [
  { id: 'home', title: 'Обзор', group: 'Обзор', ico: '◈', badge: '', desc: 'Стартовая точка и карта инструментов.' },
  { id: 'ioc', title: 'IoC / Артефакты', group: 'Анализ и почта', ico: '⬡', badge: 'В RAM контейнера', desc: 'Логи и архивы на следы шпионского ПО.' },
  { id: 'eml', title: 'EML / MSG Analyzer', group: 'Анализ и почта', ico: '✉', badge: 'В RAM контейнера', desc: 'Разбор писем: фишинг, вложения, QR.' },
  { id: 'email-security', title: 'Email Security', group: 'Анализ и почта', ico: '🛡', badge: 'Публичные DNS, без хранения', desc: 'SPF, DKIM, DMARC, MTA-STS домена.' },
  { id: 'osint', title: 'OSINT Hub', group: 'Сеть и веб', ico: '◎', badge: 'Публичные DNS/HTTP, без хранения', desc: 'IP, домены, URL, хэши: DNS, RDAP, pivot.' },
  { id: 'ports', title: 'Port Lookup', group: 'Сеть и веб', ico: '⇄', badge: 'Только чтение датасета', desc: 'Справочник 6119 портов с рисками.' },
  { id: 'headers', title: 'Security Headers', group: 'Сеть и веб', ico: '≡', badge: 'Публичные HTTP, без хранения', desc: 'Аудит заголовков безопасности сайта.' },
  { id: 'dataforge', title: 'DataForge', group: 'Данные и офенсив', ico: '⚒', badge: 'Только в браузере', desc: 'Локальный конструктор преобразований данных.' },
  { id: 'lolbas', title: 'LOLBAS Checker', group: 'Данные и офенсив', ico: '⌘', badge: 'Только в браузере', desc: 'Проверка команд на LOLBins.' },
  { id: 'revshell', title: 'Reverse Shell', group: 'Данные и офенсив', ico: '↩', badge: 'Только в браузере', desc: 'Генератор шаблонов для авторизованных тестов.' },
];

const state = {
  current: 'home',
  params: {},
  authRequired: false,
  modules: {},
};

async function loadTool(id) {
  if (id === 'home') return null;
  if (!state.modules[id]) {
    state.modules[id] = await import(`/static/tools/${id}.js`);
  }
  return state.modules[id];
}

export function navigate(id, params = {}) {
  const target = `#${id}`;
  if (location.hash !== target) {
    state.params = params;
    location.hash = target;
  } else {
    state.params = params;
    render();
  }
}

async function render() {
  const hash = (location.hash || '#home').slice(1).split('?')[0];
  const tool = TOOLS.find((t) => t.id === hash) || TOOLS[0];
  state.current = tool.id;
  document.getElementById('page-title').textContent = tool.title;
  const badgeEl = document.getElementById('page-badge');
  badgeEl.innerHTML = tool.badge
    ? `<span class="privacy-badge ${tool.badge.includes('браузер') ? '' : tool.badge.includes('RAM') ? 'ram' : 'net'}">${esc(tool.badge)}</span>`
    : '';
  document.querySelectorAll('.nav-item').forEach((n) => n.classList.toggle('active', n.dataset.id === tool.id));
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('sidebar-backdrop').classList.remove('open');

  const page = document.getElementById('page');
  page.innerHTML = '';
  window.scrollTo(0, 0);

  if (tool.id === 'home') {
    renderHome(page);
    return;
  }
  try {
    const mod = await loadTool(tool.id);
    if (state.current !== tool.id) return;
    await mod.render(page, state.params || {}, { navigate });
  } catch (err) {
    page.innerHTML = `<div class="card"><p style="color:var(--bad)">Не удалось загрузить инструмент: ${esc(err.message)}</p></div>`;
  }
  state.params = {};
}

function renderHome(page) {
  page.appendChild(el(`<div class="card">
    <h2>С чего начать</h2>
    <p class="sub">Midnight Protocol — комплект инструментов анализа угроз, работающий в изолированном контейнере. Нажмите <span class="mono">Ctrl K</span> и вставьте индикатор (IP, домен, URL, хэш, порт) — палитра сама предложит нужный инструмент.</p>
    <div class="chip-row">
      <span class="badge violet">Все файлы обрабатываются в RAM</span>
      <span class="badge info">Ничего не сохраняется на диск</span>
      <span class="badge ok">SSRF-защита внешних запросов</span>
    </div>
  </div>`));
  const grid = el('<div class="grid cols-2"></div>');
  for (const tool of TOOLS.filter((t) => t.id !== 'home')) {
    const card = el(`<div class="card" style="cursor:pointer;margin:0">
      <div class="row" style="justify-content:space-between">
        <h2 style="margin:0">${tool.ico} ${esc(tool.title)}</h2>
      </div>
      <p class="sub" style="margin-top:8px">${esc(tool.desc)}</p>
      <span class="badge" style="margin-top:6px">${esc(tool.badge)}</span>
    </div>`);
    card.onclick = () => navigate(tool.id);
    grid.appendChild(card);
  }
  page.appendChild(grid);
}

// --- Навигация ---------------------------------------------------------------

function buildNav() {
  const nav = document.getElementById('nav');
  const groups = [];
  for (const tool of TOOLS) {
    let group = groups.find((g) => g.name === tool.group);
    if (!group) { group = { name: tool.group, items: [] }; groups.push(group); }
    group.items.push(tool);
  }
  for (const group of groups) {
    const wrap = el(`<div class="nav-group"><div class="nav-title">${esc(group.name)}</div></div>`);
    for (const tool of group.items) {
      const item = el(`<a class="nav-item" data-id="${tool.id}" href="#${tool.id}"><span class="ico">${tool.ico}</span>${esc(tool.title)}</a>`);
      wrap.appendChild(item);
    }
    nav.appendChild(wrap);
  }
}

// --- Command Palette ---------------------------------------------------------

const paletteState = { open: false, items: [], active: 0 };

function paletteEntries(query) {
  const q = query.trim().toLowerCase();
  const entries = [];
  const indicator = detectIndicator(query);
  if (indicator) {
    if (indicator.type === 'port') {
      entries.push({ title: `Port Lookup: порт ${query.trim()}`, hint: indicator.label, action: () => navigate('ports', { prefill: query.trim(), autorun: true }) });
    } else {
      entries.push({ title: `OSINT Hub: проверить «${query.trim()}»`, hint: indicator.label, action: () => navigate('osint', { prefill: query.trim(), autorun: true }) });
    }
    if (indicator.type === 'domain' || indicator.type === 'url') {
      entries.push({ title: 'Email Security: аудит домена', hint: indicator.label, action: () => navigate('email-security', { prefill: query.trim(), autorun: true }) });
      entries.push({ title: 'Security Headers: сканировать', hint: indicator.label, action: () => navigate('headers', { prefill: query.trim(), autorun: true }) });
    }
  }
  for (const tool of TOOLS) {
    if (!q || tool.title.toLowerCase().includes(q) || tool.id.includes(q)) {
      entries.push({ title: tool.title, hint: tool.group, action: () => navigate(tool.id) });
    }
  }
  if (!entries.length) entries.push({ title: 'EML / MSG Analyzer', hint: 'Анализ и почта', action: () => navigate('eml') });
  return entries.slice(0, 9);
}

function renderPaletteList() {
  const list = document.getElementById('palette-list');
  list.innerHTML = '';
  if (!paletteState.items.length) {
    list.innerHTML = '<div class="palette-empty">Ничего не найдено</div>';
    return;
  }
  paletteState.items.forEach((item, idx) => {
    const row = el(`<div class="palette-item ${idx === paletteState.active ? 'active' : ''}">
      <span>${esc(item.title)}</span><span class="hint">${esc(item.hint)}</span>
    </div>`);
    row.onclick = () => { closePalette(); item.action(); };
    row.onmousemove = () => { paletteState.active = idx; renderPaletteList(); };
    list.appendChild(row);
  });
}

function openPalette() {
  paletteState.open = true;
  document.getElementById('palette-overlay').classList.add('open');
  const input = document.getElementById('palette-input');
  input.value = '';
  paletteState.items = paletteEntries('');
  paletteState.active = 0;
  renderPaletteList();
  setTimeout(() => input.focus(), 30);
}

function closePalette() {
  paletteState.open = false;
  document.getElementById('palette-overlay').classList.remove('open');
}

function initPalette() {
  document.getElementById('open-palette').onclick = openPalette;
  document.getElementById('palette-overlay').onclick = (e) => {
    if (e.target.id === 'palette-overlay') closePalette();
  };
  const input = document.getElementById('palette-input');
  input.oninput = () => {
    paletteState.items = paletteEntries(input.value);
    paletteState.active = 0;
    renderPaletteList();
  };
  input.onkeydown = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); paletteState.active = Math.min(paletteState.active + 1, paletteState.items.length - 1); renderPaletteList(); }
    if (e.key === 'ArrowUp') { e.preventDefault(); paletteState.active = Math.max(paletteState.active - 1, 0); renderPaletteList(); }
    if (e.key === 'Enter') {
      e.preventDefault();
      const item = paletteState.items[paletteState.active];
      if (item) { closePalette(); item.action(); }
    }
    if (e.key === 'Escape') closePalette();
  };
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (paletteState.open) closePalette(); else openPalette();
    }
  });
}

// --- Авторизация --------------------------------------------------------------

async function checkAuth() {
  // Убираем ?token= из адресной строки (cookie уже выставлен сервером)
  const url = new URL(location.href);
  if (url.searchParams.has('token')) {
    url.searchParams.delete('token');
    history.replaceState(null, '', url.pathname + url.search + url.hash);
  }
  try {
    const status = await api('/api/auth/status');
    state.authRequired = status.auth_required;
    if (status.authorized) {
      showApp();
    } else {
      showAuthScreen();
    }
  } catch {
    showAuthScreen();
  }
}

function showApp() {
  document.getElementById('auth-screen').classList.remove('open');
  document.getElementById('app').style.visibility = 'visible';
  if (state.authRequired) {
    const btn = document.getElementById('logout-btn');
    btn.style.display = '';
    btn.onclick = async () => {
      try { await api('/api/logout', { method: 'POST' }); } catch { /* игнорируем */ }
      location.reload();
    };
  }
}

function showAuthScreen() {
  document.getElementById('auth-screen').classList.add('open');
  const input = document.getElementById('auth-token');
  const btn = document.getElementById('auth-btn');
  const errEl = document.getElementById('auth-error');
  const submit = async () => {
    errEl.textContent = '';
    btn.disabled = true;
    try {
      await apiPost('/api/auth', { token: input.value.trim() });
      input.value = '';
      showApp();
    } catch (err) {
      errEl.textContent = err.message || 'Неверный токен доступа';
    } finally {
      btn.disabled = false;
    }
  };
  btn.onclick = submit;
  input.onkeydown = (e) => { if (e.key === 'Enter') submit(); };
  setTimeout(() => input.focus(), 50);
}

// --- Запуск -------------------------------------------------------------------

buildNav();
initPalette();
document.getElementById('menu-btn').onclick = () => {
  document.getElementById('sidebar').classList.toggle('open');
  document.getElementById('sidebar-backdrop').classList.toggle('open');
};
document.getElementById('sidebar-backdrop').onclick = () => {
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('sidebar-backdrop').classList.remove('open');
};
window.addEventListener('hashchange', render);
checkAuth().then(render);
