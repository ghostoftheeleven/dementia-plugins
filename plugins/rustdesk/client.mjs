/**
 * RustDesk Server — самодостаточный клиентский ESM-модуль плагина для Dementia Panel Runtime v2.
 * Все запросы выполняются только в API плагина /api/p/rustdesk.
 */

const STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  partial: 'Запущен не полностью',
  not_installed: 'Не установлен',
};

const STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  partial: 'bg-warn-soft text-warn',
  not_installed: 'bg-soft text-muted',
};

const ICONS = {
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',
};

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function relayAddress(host) {
  const value = String(host ?? '');
  return `${value.includes(':') && !value.startsWith('[') ? `[${value}]` : value}:21117`;
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'rustdesk')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function allServers(ctx) {
  const list = typeof ctx.getServers === 'function' ? ctx.getServers() : ctx.servers;
  return Array.isArray(list) ? list : [];
}

function isRemote(server) {
  return Boolean(server?.remote_panel_id);
}

function icon(name, className) {
  return ICONS[name].replace('<svg ', `<svg class="${className}" `);
}

function actionLabel(state, mismatch) {
  if (mismatch) return 'Переустановить';
  if (state?.status === 'running') return 'Перезапустить';
  if (state?.status === 'not_installed' || !state) return 'Установить RustDesk';
  return 'Восстановить';
}

async function copyValue(ctx, label, value) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    ctx.toast?.(`${label}: скопировано`, 'success');
  } catch {
    ctx.toast?.('Не удалось скопировать в буфер обмена', 'error');
  }
}

function connectionFields(idServer, relayServer, publicKey) {
  return [
    ['ID-сервер', idServer],
    ['Relay-сервер', relayServer],
    ['Публичный ключ', publicKey],
  ];
}

function mismatchWarning(state) {
  if (!state?.relay_mismatch) return '';
  return `<p role="alert" class="rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
    Адрес ноды изменился: контейнер hbbs настроен на <span class="font-mono">${esc(state.configured_relay_server)}</span>. Нажмите «Переустановить», чтобы обновить адрес relay-сервера.
  </p>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  const statuses = new Map();
  const overview = new Map();
  const busy = new Map();
  const errors = new Map();
  const copyItems = new Map();
  let overviewError = '';
  let lastFingerprint = null;

  const localServers = () => allServers(ctx).filter((server) => !isRemote(server));

  function fingerprint() {
    return localServers().map((server) => [
      server.id,
      server.name,
      server.host,
      server.status,
      server.rustdesk_public_key ?? '',
    ]).map((parts) => JSON.stringify(parts)).join('|');
  }

  function savedEntry(server) {
    return overview.get(server.id) || null;
  }

  function publicKeyFor(server) {
    const state = statuses.get(server.id);
    if (state) return state.public_key;
    const saved = savedEntry(server);
    return saved?.public_key ?? server.rustdesk_public_key ?? null;
  }

  function statusPresentation(server) {
    const state = statuses.get(server.id);
    if (state) return { label: STATUS_LABEL[state.status] || state.status, className: STATUS_CLASS[state.status] || 'bg-soft text-muted' };
    const known = publicKeyFor(server) || savedEntry(server)?.installed;
    return known
      ? { label: 'Статус не проверен', className: 'bg-warn-soft text-warn' }
      : { label: 'Не установлен', className: 'bg-soft text-muted' };
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
  }

  function renderField(label, value) {
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 flex min-w-0 items-start gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  async function checkStatus(server) {
    if (busy.has(server.id)) return;
    const previousKey = publicKeyFor(server);
    busy.set(server.id, 'refresh');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, { installed: value.status !== 'not_installed', public_key: value.public_key });
      if (value.public_key !== previousKey) ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки RustDesk');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function install(server) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    if (state?.status === 'running') {
      const mismatch = Boolean(state.relay_mismatch);
      const confirmed = await ctx.confirm?.({
        title: mismatch ? 'Переустановить RustDesk Server?' : 'Перезапустить RustDesk Server?',
        message: mismatch
          ? 'Контейнеры RustDesk будут пересозданы с новым адресом relay-сервера. Подключения клиентов кратковременно прервутся; ключ сервера и настройки сохранятся.'
          : 'Контейнеры RustDesk будут пересозданы. Подключения клиентов кратковременно прервутся; ключ сервера и настройки сохранятся.',
        confirmLabel: mismatch ? 'Переустановить' : 'Перезапустить',
      });
      if (!confirmed) return;
    }
    busy.set(server.id, 'install');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}`, { method: 'POST' });
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, { installed: true, public_key: value.public_key });
      ctx.toast?.(`RustDesk Server готов к подключению на «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка установки RustDesk';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function remove(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: `Удалить RustDesk с «${server.name}»?`,
      message: 'Контейнеры и ключ RustDesk будут удалены с ноды. Клиенты больше не смогут подключаться. Правила фаервола, созданные панелью, тоже будут удалены.',
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'remove');
    errors.delete(server.id);
    render();
    try {
      await apiFetch(ctx, `/servers/${server.id}`, { method: 'DELETE' });
      if (destroyed) return;
      statuses.set(server.id, {
        status: 'not_installed',
        hbbs: 'missing',
        hbbr: 'missing',
        id_server: server.host,
        relay_server: relayAddress(server.host),
        public_key: null,
      });
      overview.delete(server.id);
      ctx.toast?.(`RustDesk Server удалён с «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка удаления RustDesk';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  function renderCard(server) {
    const state = statuses.get(server.id) || null;
    const saved = savedEntry(server);
    const publicKey = publicKeyFor(server);
    const idServer = state?.id_server ?? server.host;
    const relayServer = state?.relay_server ?? relayAddress(server.host);
    const presentation = statusPresentation(server);
    const action = busy.get(server.id) || null;
    const error = errors.get(server.id) || '';
    const removable = state ? state.status !== 'not_installed' || Boolean(publicKey) : Boolean(publicKey || saved?.installed);
    const mismatch = Boolean(state?.relay_mismatch);
    const fields = connectionFields(idServer, relayServer, publicKey);

    return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="RustDesk Server на ноде ${esc(server.name)}">
      <div class="flex flex-wrap items-start gap-2">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-open-server="${Number(server.id)}" class="min-w-0 truncate text-sm font-semibold text-ink hover:underline">${esc(server.name)}</button>
            <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${presentation.className}">${esc(presentation.label)}</span>
          </div>
          <div class="mt-1 truncate font-mono text-xs text-faint">${esc(server.host)}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
          <button type="button" data-check="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('refresh', `h-3.5 w-3.5 ${action === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          <button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('server', 'h-3.5 w-3.5')}
            ${esc(actionLabel(state, mismatch))}
          </button>
          ${removable ? `<button type="button" data-remove="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>` : ''}
        </div>`}
      </div>
      <p class="text-xs text-muted">Отдельный сервис удалённого доступа; не зависит от AmneziaWG или VLESS.</p>
      <div class="grid grid-cols-1 gap-2">
        ${fields.map(([label, value]) => renderField(label, value)).join('')}
      </div>
      ${mismatchWarning(state)}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-xs text-muted">${action === 'refresh' ? 'Проверка RustDesk по SSH…' : action === 'install' ? 'Установка RustDesk…' : 'Удаление RustDesk…'}</p>` : ''}
    </section>`;
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const servers = localServers();
    lastFingerprint = fingerprint();
    if (servers.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых локальных серверов. Добавьте сервер в разделе «Серверы», чтобы установить RustDesk Server.
      </div>`;
      return;
    }
    container.innerHTML = `${overviewError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(overviewError)}</p>` : ''}
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">${servers.map(renderCard).join('')}</div>`;

    container.querySelectorAll('[data-open-server]').forEach((button) => {
      button.addEventListener('click', () => ctx.onOpenServer?.(Number(button.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-check]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-check')));
        if (server) void checkStatus(server);
      });
    });
    container.querySelectorAll('[data-install]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-install')));
        if (server) void install(server);
      });
    });
    container.querySelectorAll('[data-remove]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-remove')));
        if (server) void remove(server);
      });
    });
    container.querySelectorAll('[data-copy]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = copyItems.get(button.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
  }

  async function loadOverview() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      overview.clear();
      for (const row of data.servers || []) {
        overview.set(row.id, { installed: Boolean(row.installed), public_key: row.public_key ?? null, relay_host: row.relay_host ?? null });
      }
      overviewError = '';
    } catch (err) {
      if (!destroyed) overviewError = err instanceof Error ? err.message : 'Не удалось загрузить состояние RustDesk';
    } finally {
      if (!destroyed) render();
    }
  }

  render();
  void loadOverview();
  const timer = setInterval(() => {
    if (!destroyed && fingerprint() !== lastFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}

export function mountServerSlot(container, ctx) {
  let destroyed = false;
  let state = null;
  let saved = null;
  let error = '';
  let lastServerFingerprint = null;
  const copyItems = new Map();

  function currentServer() {
    const base = ctx.server || {};
    if (typeof ctx.getServer === 'function') return ctx.getServer() || base;
    const fresh = allServers(ctx).find((item) => item.id === base.id);
    return fresh || base;
  }

  function serverFingerprint() {
    const server = currentServer();
    return JSON.stringify([server.id, server.name, server.host, server.status, server.remote_panel_id ?? '', server.rustdesk_public_key ?? '']);
  }

  const initialServer = currentServer();
  const remote = isRemote(initialServer);
  const canUseSsh = !ctx.readOnly && !remote;
  let busy = canUseSsh ? 'refresh' : null;

  function publicKey() {
    const server = currentServer();
    if (state) return state.public_key;
    return saved?.public_key ?? server.rustdesk_public_key ?? null;
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
  }

  function renderField(label, value) {
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 flex min-w-0 items-start gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  async function loadSaved() {
    const server = currentServer();
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      saved = (data.servers || []).find((row) => row.id === server.id) || null;
    } catch (err) {
      if (!destroyed && !canUseSsh) error = err instanceof Error ? err.message : 'Не удалось загрузить состояние RustDesk';
    } finally {
      if (!destroyed) render();
    }
  }

  async function refresh() {
    if (!canUseSsh || busy) return;
    const server = currentServer();
    const previousKey = publicKey();
    busy = 'refresh';
    error = '';
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      state = value;
      saved = { installed: value.status !== 'not_installed', public_key: value.public_key };
      if (value.public_key !== previousKey) ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки RustDesk';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function refreshInitial() {
    if (!canUseSsh) return;
    const server = currentServer();
    const previousKey = publicKey();
    error = '';
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      state = value;
      saved = { installed: value.status !== 'not_installed', public_key: value.public_key };
      if (value.public_key !== previousKey) ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки RustDesk';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function install() {
    if (!canUseSsh || busy) return;
    const server = currentServer();
    if (state?.status === 'running') {
      const mismatch = Boolean(state.relay_mismatch);
      const confirmed = await ctx.confirm?.({
        title: mismatch ? 'Переустановить RustDesk Server?' : 'Перезапустить RustDesk Server?',
        message: mismatch
          ? 'Контейнеры RustDesk будут пересозданы с новым адресом relay-сервера. Подключения клиентов кратковременно прервутся; ключ сервера и настройки сохранятся.'
          : 'Контейнеры RustDesk будут пересозданы. Подключения клиентов кратковременно прервутся; ключ сервера и настройки сохранятся.',
        confirmLabel: mismatch ? 'Переустановить' : 'Перезапустить',
      });
      if (!confirmed) return;
    }
    busy = 'install';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}`, { method: 'POST' });
      if (destroyed) return;
      saved = { installed: true, public_key: state.public_key };
      ctx.toast?.('RustDesk Server готов к подключению', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка установки RustDesk';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function remove() {
    if (!canUseSsh || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Удалить RustDesk Server?',
      message: 'Контейнеры и ключ RustDesk будут удалены с ноды. Клиенты больше не смогут подключаться. Правила фаервола, созданные панелью, тоже будут удалены.',
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy = 'remove';
    error = '';
    render();
    try {
      await apiFetch(ctx, `/servers/${server.id}`, { method: 'DELETE' });
      if (destroyed) return;
      state = {
        status: 'not_installed',
        hbbs: 'missing',
        hbbr: 'missing',
        id_server: server.host,
        relay_server: relayAddress(server.host),
        public_key: null,
      };
      saved = null;
      ctx.toast?.('RustDesk Server удалён', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка удаления RustDesk';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const server = currentServer();
    lastServerFingerprint = serverFingerprint();
    const key = publicKey();
    const idServer = state?.id_server ?? server.host;
    const relayServer = state?.relay_server ?? relayAddress(server.host);
    const statusLabel = state ? STATUS_LABEL[state.status] : key ? 'Статус не проверен' : 'Не установлен';
    const statusClass = state ? STATUS_CLASS[state.status] : key ? 'bg-warn-soft text-warn' : 'bg-soft text-muted';
    const removable = state ? state.status !== 'not_installed' || Boolean(key) : Boolean(key || saved?.installed);
    const mismatch = Boolean(state?.relay_mismatch);
    const fields = connectionFields(idServer, relayServer, key);

    container.innerHTML = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="RustDesk Server">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-2 min-w-0">
          ${icon('server', 'w-4 h-4 text-brand flex-shrink-0')}
          <h3 class="font-semibold text-sm text-ink">RustDesk Server</h3>
        </div>
        <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${statusClass}">${esc(statusLabel)}</span>
        ${ctx.readOnly || remote ? '' : `<div class="flex flex-wrap gap-2 ml-auto">
          <button type="button" data-action="refresh" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''} aria-label="Проверить статус RustDesk">
            ${icon('refresh', `h-3.5 w-3.5 ${busy === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          <button type="button" data-action="install" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('server', 'h-3.5 w-3.5')}
            ${esc(actionLabel(state, mismatch))}
          </button>
          ${removable ? `<button type="button" data-action="remove" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>` : ''}
        </div>`}
      </div>

      ${remote ? `<p class="text-xs text-muted">Нода партнёра управляется владельцем и не имеет SSH-доступа для установки RustDesk.</p>` : `
        <p class="text-xs text-muted">Отдельный сервис удалённого доступа; не зависит от AmneziaWG или VLESS.</p>
        <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
          ${fields.map(([label, value]) => renderField(label, value)).join('')}
        </div>
        ${mismatchWarning(state)}
        ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
        ${busy ? `<p role="status" class="text-xs text-muted">${busy === 'refresh' ? 'Проверка RustDesk по SSH…' : busy === 'install' ? 'Установка RustDesk…' : 'Удаление RustDesk…'}</p>` : ''}
      `}
    </section>`;

    container.querySelector('[data-action="refresh"]')?.addEventListener('click', () => void refresh());
    container.querySelector('[data-action="install"]')?.addEventListener('click', () => void install());
    container.querySelector('[data-action="remove"]')?.addEventListener('click', () => void remove());
    container.querySelectorAll('[data-copy]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = copyItems.get(button.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
  }

  render();
  void loadSaved();
  if (canUseSsh) void refreshInitial();
  const timer = setInterval(() => {
    if (!destroyed && serverFingerprint() !== lastServerFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}
