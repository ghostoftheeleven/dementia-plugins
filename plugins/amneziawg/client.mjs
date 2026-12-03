/**
 * AmneziaWG — клиентский ESM-модуль плагина для Dementia Panel Runtime v3.
 * Рабочая область «Ноды AmneziaWG» (обфускация, версии, справочник клиентов)
 * и компактный слот параметров обфускации на странице ноды.
 */

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1 1 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>',
};

const STATUS_LABEL = {
  online: 'AmneziaWG активен',
  installing: 'Идёт установка',
  offline: 'Недоступна',
  error: 'Ошибка',
  pending: 'Ожидает установки',
  uninstalled: 'Не установлена',
};

const STATUS_CLASS = {
  online: 'bg-ok-soft text-ok',
  installing: 'bg-warn-soft text-warn',
  offline: 'bg-bad-soft text-bad',
  error: 'bg-bad-soft text-bad',
  pending: 'bg-soft text-muted',
  uninstalled: 'bg-soft text-muted',
};

const PLATFORM_LABEL = {
  ios: 'iOS',
  android: 'Android',
  windows: 'Windows',
  macos: 'macOS',
  linux: 'Linux',
  androidtv: 'Android TV',
  appletv: 'Apple TV',
};

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function icon(name, className) {
  return ICONS[name].replace('<svg ', `<svg class="${className}" `);
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'amneziawg')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function allServers(ctx) {
  const list = typeof ctx.getServers === 'function' ? ctx.getServers() : ctx.servers;
  return Array.isArray(list) ? list : [];
}

function isAwgServer(server) {
  return (server?.protocol || 'awg') === 'awg';
}

function endpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function statusMeta(status) {
  return {
    label: STATUS_LABEL[status] || String(status || 'неизвестно'),
    className: STATUS_CLASS[status] || 'bg-soft text-muted',
  };
}

function versionMeta(value) {
  const version = String(value ?? '').trim();
  if (version.startsWith('3')) return { label: `AWG ${version}`, className: 'bg-brand text-on-accent' };
  if (version) return { label: `AWG ${version}`, className: 'bg-soft text-muted' };
  return null;
}

function junkRange(node) {
  const jmin = node.jmin ?? '—';
  const jmax = node.jmax ?? '—';
  return `${jmin}–${jmax}`;
}

function sValues(node) {
  return [node.s1, node.s2, node.s3, node.s4].filter((v) => v !== null && v !== undefined).join(' / ') || '—';
}

function hValues(node) {
  return [node.h1, node.h2, node.h3, node.h4].filter((v) => v !== null && v !== undefined).join(' / ') || '—';
}

function renderClientGuide(clients) {
  if (!clients.length) return '';
  return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="Поддерживаемые клиенты">
    <div class="flex items-center gap-2">
      ${icon('shield', 'w-4 h-4 text-brand flex-shrink-0')}
      <h3 class="text-sm font-semibold text-ink">Поддерживаемые клиенты</h3>
    </div>
    <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
      ${clients.map((client) => `<div class="rounded-lg border border-line bg-paper px-3 py-2 min-w-0">
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-xs font-semibold text-ink">${esc(client.name)}</span>
          <span class="text-xs text-faint">${esc((client.platforms || []).map((p) => PLATFORM_LABEL[p] || p).join(' · '))}</span>
        </div>
        ${client.awg3 ? `<p class="mt-1 text-xs text-muted">AWG 3.x: ${esc(client.awg3)}</p>` : ''}
        ${client.note ? `<p class="mt-1 text-xs text-muted">${esc(client.note)}</p>` : ''}
        ${client.link ? `<p class="mt-1 text-xs text-faint">${esc(client.link)}</p>` : ''}
      </div>`).join('')}
    </div>
  </section>`;
}

function renderObfuscationGrid(node) {
  const item = (label, value) => `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
    <div class="text-xs text-faint">${esc(label)}</div>
    <div class="mt-1 truncate font-mono text-xs text-ink">${esc(value ?? '—')}</div>
  </div>`;
  return `<div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
    ${item('Jc', node.jc)}
    ${item('Jmin–Jmax', junkRange(node))}
    ${item('S1–S4', sValues(node))}
    ${item('H1–H4', hValues(node))}
  </div>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  let apiNodes = new Map();
  let clients = [];
  let loadError = '';
  let guideError = '';
  let lastFingerprint = null;

  function mergedNodes() {
    const byId = new Map();
    for (const row of apiNodes.values()) byId.set(Number(row.id), { ...row });
    for (const server of allServers(ctx)) {
      if (!isAwgServer(server)) continue;
      const id = Number(server.id);
      const previous = byId.get(id) || {};
      byId.set(id, {
        ...previous,
        ...server,
        port: server.awg_port ?? previous.port,
        last_error: server.last_error ?? previous.last_error,
        remote_panel_id: server.remote_panel_id ?? previous.remote_panel_id,
      });
    }
    return [...byId.values()].sort((a, b) => Number(a.id) - Number(b.id));
  }

  function fingerprint() {
    return JSON.stringify(allServers(ctx).filter(isAwgServer).map((s) => [
      s.id,
      s.name,
      s.host,
      s.awg_port,
      s.status,
      s.awg_version,
      s.last_error,
      s.remote_panel_id,
    ]));
  }

  function renderNode(node) {
    const id = Number(node.id);
    const meta = statusMeta(node.status);
    const version = versionMeta(node.awg_version);
    const remote = Boolean(node.remote_panel_id);

    return `<article class="bg-card border border-line rounded-2xl p-4 space-y-3 text-xs" aria-label="AmneziaWG-нода ${esc(node.name)}">
      <div class="flex flex-wrap items-start justify-between gap-2">
        <div class="min-w-0">
          <button type="button" data-open-server="${id}" class="block min-w-0 truncate text-sm font-semibold text-ink hover:underline">${esc(node.name)}</button>
          <div class="mt-0.5 truncate font-mono text-xs text-faint">${esc(endpointHost(node.host))}:${esc(node.port ?? node.awg_port ?? '—')}/udp</div>
        </div>
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${meta.className}">${esc(meta.label)}</span>
          ${version ? `<span class="rounded-full px-2.5 py-1 text-xs font-semibold ${version.className}">${esc(version.label)}</span>` : ''}
          ${remote ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Партнёр</span>' : ''}
        </div>
      </div>

      ${renderObfuscationGrid(node)}

      ${node.last_error ? `<p role="alert" class="rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(node.last_error)}</p>` : ''}

      <div class="flex flex-wrap items-center justify-end gap-2 border-t border-line/70 pt-3">
        <button type="button" data-open-server="${id}" class="inline-flex items-center gap-1 text-xs text-muted hover:text-ink">
          <span>Открыть</span>
          ${icon('arrow', 'h-3.5 w-3.5')}
        </button>
      </div>
    </article>`;
  }

  function render() {
    if (destroyed) return;
    const nodes = mergedNodes();
    lastFingerprint = fingerprint();
    if (nodes.length === 0) {
      container.innerHTML = `${loadError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(loadError)}</p>` : ''}
        <div class="bg-card border border-line rounded-2xl p-8 text-center space-y-3">
          <div class="mx-auto grid h-11 w-11 place-items-center rounded-xl border border-line bg-soft text-muted">${icon('server', 'h-5 w-5')}</div>
          <h3 class="text-sm font-semibold text-ink">AmneziaWG-нод пока нет</h3>
          <p class="mx-auto max-w-md text-xs text-muted">Добавьте сервер в разделе «Серверы» — протокол AmneziaWG выбирается по умолчанию. После установки нода появится здесь с версией AWG и параметрами обфускации.</p>
        </div>
        ${renderClientGuide(clients)}`;
      return;
    }

    container.innerHTML = `${loadError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(loadError)}</p>` : ''}
      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4" role="list" aria-label="Ноды AmneziaWG">
        ${nodes.map((node) => `<div role="listitem">${renderNode(node)}</div>`).join('')}
      </div>
      <div class="mt-4">${renderClientGuide(clients)}</div>
      ${guideError ? `<p role="alert" class="mt-3 text-xs text-warn">${esc(guideError)}</p>` : ''}`;

    container.querySelectorAll('[data-open-server]').forEach((button) => {
      button.addEventListener('click', () => ctx.onOpenServer?.(Number(button.getAttribute('data-open-server'))));
    });
  }

  async function loadNodes() {
    try {
      const data = await apiFetch(ctx, '/nodes');
      if (destroyed) return;
      apiNodes = new Map((data.nodes || []).map((row) => [Number(row.id), row]));
      loadError = '';
    } catch (err) {
      if (!destroyed) loadError = err instanceof Error ? err.message : 'Не удалось загрузить список AmneziaWG-нод';
    } finally {
      if (!destroyed) render();
    }
  }

  async function loadGuide() {
    try {
      const data = await apiFetch(ctx, '/clients-guide');
      if (destroyed) return;
      clients = Array.isArray(data.clients) ? data.clients : [];
      guideError = '';
    } catch (err) {
      if (!destroyed) guideError = err instanceof Error ? err.message : 'Не удалось загрузить справочник клиентов';
    } finally {
      if (!destroyed) render();
    }
  }

  render();
  void loadNodes();
  void loadGuide();
  const timer = setInterval(() => {
    if (destroyed) return;
    if (fingerprint() !== lastFingerprint) render();
  }, 2000);
  const reloadTimer = setInterval(() => {
    if (!destroyed) void loadNodes();
  }, 15000);

  return () => {
    destroyed = true;
    clearInterval(timer);
    clearInterval(reloadTimer);
  };
}

export function mountServerSlot(container, ctx) {
  function currentServer() {
    const base = ctx.server || {};
    if (typeof ctx.getServer === 'function') return ctx.getServer() || base;
    const fresh = allServers(ctx).find((item) => Number(item.id) === Number(base.id));
    return fresh || base;
  }

  function isDeployedAwg(server) {
    return isAwgServer(server) && Boolean(server?.server_public_key);
  }

  if (!isDeployedAwg(currentServer())) {
    container.innerHTML = '';
    return () => {};
  }

  let destroyed = false;
  let lastServerFingerprint = null;

  function serverFingerprint() {
    const server = currentServer();
    return JSON.stringify([
      server.id,
      server.protocol,
      server.awg_version,
      server.awg_port,
      server.jc,
      server.jmin,
      server.jmax,
      server.s1,
      server.s2,
      server.s3,
      server.s4,
      server.h1,
      server.h2,
      server.h3,
      server.h4,
      server.status,
      server.last_error,
    ]);
  }

  function field(label, value) {
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 truncate font-mono text-xs text-ink">${esc(value ?? '—')}</div>
    </div>`;
  }

  function render() {
    if (destroyed) return;
    const server = currentServer();
    if (!isDeployedAwg(server)) {
      container.innerHTML = '';
      return;
    }
    lastServerFingerprint = serverFingerprint();
    const version = versionMeta(server.awg_version);
    const meta = statusMeta(server.status);

    container.innerHTML = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="AmneziaWG — параметры обфускации">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex min-w-0 items-center gap-2">
          ${icon('shield', 'w-4 h-4 text-brand flex-shrink-0')}
          <h3 class="text-sm font-semibold text-ink">AmneziaWG — параметры обфускации</h3>
        </div>
        <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${meta.className}">${esc(meta.label)}</span>
        ${version ? `<span class="rounded-full px-2.5 py-1 text-xs font-semibold ${version.className}">${esc(version.label)}</span>` : ''}
      </div>
      <div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
        ${field('UDP-порт', server.awg_port)}
        ${field('Jc', server.jc)}
        ${field('Jmin', server.jmin)}
        ${field('Jmax', server.jmax)}
        ${field('S1', server.s1)}
        ${field('S2', server.s2)}
        ${field('S3', server.s3)}
        ${field('S4', server.s4)}
        ${field('H1', server.h1)}
        ${field('H2', server.h2)}
        ${field('H3', server.h3)}
        ${field('H4', server.h4)}
      </div>
      ${server.last_error ? `<p role="alert" class="rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(server.last_error)}</p>` : ''}
    </section>`;
  }

  render();
  const timer = setInterval(() => {
    if (!destroyed && serverFingerprint() !== lastServerFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}
