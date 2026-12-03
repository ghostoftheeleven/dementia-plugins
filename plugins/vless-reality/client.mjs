/**
 * VLESS Reality — клиентский ESM-модуль плагина для Dementia Panel Runtime v3.
 * Рабочая область «Ноды VLESS Reality» и компактный диагностический слот на странице ноды.
 */

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1 1 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>',
};

const STATUS_LABEL = {
  online: 'VLESS активен',
  installing: 'Идёт установка',
  offline: 'Недоступна',
  error: 'Ошибка',
  uninstalled: 'Не установлена',
};

const STATUS_CLASS = {
  online: 'bg-ok-soft text-ok',
  installing: 'bg-warn-soft text-warn',
  offline: 'bg-bad-soft text-bad',
  error: 'bg-bad-soft text-bad',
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
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'vless-reality')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function allServers(ctx) {
  const list = typeof ctx.getServers === 'function' ? ctx.getServers() : ctx.servers;
  return Array.isArray(list) ? list : [];
}

function endpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function boolish(value) {
  return value === true || value === 1 || value === '1';
}

function transportLabel(value) {
  return String(value ?? 'tcp').toLowerCase() === 'xhttp' ? 'XHTTP' : 'TCP';
}

function statusMeta(status) {
  return {
    label: STATUS_LABEL[status] || String(status || 'неизвестно'),
    className: STATUS_CLASS[status] || 'bg-soft text-muted',
  };
}

function testResultText(result) {
  if (!result) return '';
  if (result.suitable) {
    const details = [
      'подходит',
      result.latency_ms ? `${result.latency_ms} мс` : null,
      result.tls_version || 'TLS 1.3',
      result.alpn ? `ALPN ${result.alpn}` : null,
    ].filter(Boolean).join(' · ');
    return { ok: true, text: details };
  }
  return { ok: false, text: result.error || 'SNI не подходит для Reality' };
}

function renderTestResult(result) {
  if (!result) return '';
  const presentation = testResultText(result);
  return `<p role="status" class="text-xs ${presentation.ok ? 'text-ok' : 'text-warn'}">${esc(presentation.text)}</p>`;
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
        ${client.note ? `<p class="mt-1 text-xs text-muted">${esc(client.note)}</p>` : ''}
        ${client.link ? `<p class="mt-1 text-xs text-faint">${esc(client.link)}</p>` : ''}
      </div>`).join('')}
    </div>
  </section>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  let apiNodes = new Map();
  let clients = [];
  let loadError = '';
  let guideError = '';
  let lastFingerprint = null;
  const busy = new Set();
  const results = new Map();
  const errors = new Map();

  function mergedNodes() {
    const byId = new Map();
    for (const row of apiNodes.values()) byId.set(Number(row.id), { ...row });
    for (const server of allServers(ctx)) {
      if (server?.protocol !== 'vless') continue;
      const id = Number(server.id);
      const previous = byId.get(id) || {};
      byId.set(id, {
        ...previous,
        ...server,
        port: server.awg_port ?? previous.port,
        reality_sni: server.reality_sni ?? previous.reality_sni,
        xray_transport: server.xray_transport ?? previous.xray_transport,
        cdn_enabled: server.cdn_enabled ?? previous.cdn_enabled,
        cdn_domain: server.cdn_domain ?? previous.cdn_domain,
        last_error: server.last_error ?? previous.last_error,
        remote_panel_id: server.remote_panel_id ?? previous.remote_panel_id,
      });
    }
    return [...byId.values()].sort((a, b) => Number(a.id) - Number(b.id));
  }

  function fingerprint() {
    return JSON.stringify(allServers(ctx).filter((s) => s?.protocol === 'vless').map((s) => [
      s.id,
      s.name,
      s.host,
      s.awg_port,
      s.status,
      s.reality_sni,
      s.xray_transport,
      s.cdn_enabled,
      s.cdn_domain,
      s.last_error,
      s.remote_panel_id,
    ]));
  }

  async function checkSni(node) {
    const id = Number(node.id);
    const domain = String(node.reality_sni || '').trim().toLowerCase();
    if (!domain || busy.has(id)) return;
    busy.add(id);
    errors.delete(id);
    results.delete(id);
    render();
    try {
      const result = await apiFetch(ctx, '/reality-targets/test', {
        method: 'POST',
        body: JSON.stringify({ domain, port: 443 }),
      });
      if (destroyed) return;
      results.set(id, result);
      if (result.suitable) ctx.toast?.(`SNI ${domain} подходит для Reality`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось проверить SNI';
        errors.set(id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(id);
        render();
      }
    }
  }

  function renderNode(node) {
    const id = Number(node.id);
    const meta = statusMeta(node.status);
    const sni = node.reality_sni || '';
    const checking = busy.has(id);
    const result = results.get(id);
    const error = errors.get(id);
    const cdn = boolish(node.cdn_enabled) && node.cdn_domain;
    const remote = Boolean(node.remote_panel_id);

    return `<article class="bg-card border border-line rounded-2xl p-4 space-y-3 text-xs" aria-label="VLESS-нода ${esc(node.name)}">
      <div class="flex flex-wrap items-start justify-between gap-2">
        <div class="min-w-0">
          <button type="button" data-open-server="${id}" class="block min-w-0 truncate text-sm font-semibold text-ink hover:underline">${esc(node.name)}</button>
          <div class="mt-0.5 truncate font-mono text-xs text-faint">${esc(endpointHost(node.host))}:${esc(node.port ?? node.awg_port ?? '—')}/tcp</div>
        </div>
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${meta.className}">${esc(meta.label)}</span>
          ${cdn ? '<span class="rounded-full bg-brand px-2.5 py-1 text-xs font-semibold text-on-accent">CDN</span>' : ''}
          ${remote ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Партнёр</span>' : ''}
        </div>
      </div>

      <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
          <div class="text-xs text-faint">SNI Reality</div>
          <div class="mt-1 truncate font-mono text-xs text-ink">${esc(sni || '—')}</div>
        </div>
        <div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
          <div class="text-xs text-faint">Транспорт</div>
          <div class="mt-1 font-mono text-xs text-ink">${esc(transportLabel(node.xray_transport))}</div>
        </div>
      </div>

      ${cdn ? `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
        <div class="text-xs text-faint">Домен входа через CDN</div>
        <div class="mt-1 truncate font-mono text-xs text-ink">${esc(node.cdn_domain)}</div>
      </div>` : ''}

      ${node.last_error ? `<p role="alert" class="rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(node.last_error)}</p>` : ''}
      ${renderTestResult(result)}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}

      <div class="flex flex-wrap items-center justify-between gap-2 border-t border-line/70 pt-3">
        <button type="button" data-check-sni="${id}" ${!sni || checking || ctx.readOnly ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
          ${icon('refresh', `h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`)}
          ${checking ? 'Проверка…' : 'Проверить SNI'}
        </button>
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
          <h3 class="text-sm font-semibold text-ink">VLESS-нод пока нет</h3>
          <p class="mx-auto max-w-md text-xs text-muted">Добавьте сервер в разделе «Серверы» и выберите для него протокол VLESS Reality. После установки нода появится здесь вместе с SNI, транспортом и диагностикой.</p>
        </div>
        ${renderClientGuide(clients)}`;
      return;
    }

    container.innerHTML = `${loadError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(loadError)}</p>` : ''}
      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4" role="list" aria-label="Ноды VLESS Reality">
        ${nodes.map((node) => `<div role="listitem">${renderNode(node)}</div>`).join('')}
      </div>
      <div class="mt-4">${renderClientGuide(clients)}</div>
      ${guideError ? `<p role="alert" class="mt-3 text-xs text-warn">${esc(guideError)}</p>` : ''}`;

    container.querySelectorAll('[data-open-server]').forEach((button) => {
      button.addEventListener('click', () => ctx.onOpenServer?.(Number(button.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-check-sni]').forEach((button) => {
      button.addEventListener('click', () => {
        const node = mergedNodes().find((item) => Number(item.id) === Number(button.getAttribute('data-check-sni')));
        if (node) void checkSni(node);
      });
    });
  }

  async function loadNodes() {
    try {
      const data = await apiFetch(ctx, '/nodes');
      if (destroyed) return;
      apiNodes = new Map((data.nodes || []).map((row) => [Number(row.id), row]));
      loadError = '';
    } catch (err) {
      if (!destroyed) loadError = err instanceof Error ? err.message : 'Не удалось загрузить список VLESS-нод';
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

  if (currentServer()?.protocol !== 'vless') {
    container.innerHTML = '';
    return () => {};
  }

  let destroyed = false;
  let busy = false;
  let result = null;
  let error = '';
  let lastServerFingerprint = null;

  function serverFingerprint() {
    const server = currentServer();
    return JSON.stringify([
      server.id,
      server.protocol,
      server.reality_sni,
      server.xray_transport,
      server.cdn_enabled,
      server.cdn_domain,
      server.status,
      server.last_error,
    ]);
  }

  async function checkCurrentSni() {
    if (busy || ctx.readOnly) return;
    const server = currentServer();
    const domain = String(server.reality_sni || '').trim().toLowerCase();
    if (!domain) return;
    busy = true;
    result = null;
    error = '';
    render();
    try {
      result = await apiFetch(ctx, '/reality-targets/test', {
        method: 'POST',
        body: JSON.stringify({ domain, port: 443 }),
      });
      if (!destroyed && result?.suitable) ctx.toast?.(`SNI ${domain} подходит для Reality`, 'success');
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Не удалось проверить SNI';
    } finally {
      if (!destroyed) {
        busy = false;
        render();
      }
    }
  }

  function field(label, value) {
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 truncate font-mono text-xs text-ink">${esc(value || '—')}</div>
    </div>`;
  }

  function render() {
    if (destroyed) return;
    const server = currentServer();
    if (server?.protocol !== 'vless') {
      container.innerHTML = '';
      return;
    }
    lastServerFingerprint = serverFingerprint();
    const meta = statusMeta(server.status);
    const sni = server.reality_sni || '';
    const cdn = boolish(server.cdn_enabled) && server.cdn_domain;

    container.innerHTML = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="VLESS Reality — диагностика SNI">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex min-w-0 items-center gap-2">
          ${icon('shield', 'w-4 h-4 text-brand flex-shrink-0')}
          <h3 class="text-sm font-semibold text-ink">VLESS Reality — диагностика SNI</h3>
        </div>
        <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${meta.className}">${esc(meta.label)}</span>
        ${cdn ? '<span class="rounded-full bg-brand px-2.5 py-1 text-xs font-semibold text-on-accent">CDN</span>' : ''}
        ${ctx.readOnly ? '' : `<button type="button" data-action="check" ${!sni || busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50 sm:ml-auto">
          ${icon('refresh', `h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`)}
          ${busy ? 'Проверка…' : 'Проверить текущий SNI'}
        </button>`}
      </div>
      <div class="grid grid-cols-1 gap-2 sm:grid-cols-3">
        ${field('Текущий SNI', sni)}
        ${field('Транспорт', transportLabel(server.xray_transport))}
        ${field('CDN-домен', cdn ? server.cdn_domain : '—')}
      </div>
      ${server.last_error ? `<p role="alert" class="rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(server.last_error)}</p>` : ''}
      ${renderTestResult(result)}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${busy ? '<p role="status" class="text-xs text-muted">Проверка TLS 1.3 и HTTP/2…</p>' : ''}
    </section>`;

    container.querySelector('[data-action="check"]')?.addEventListener('click', () => void checkCurrentSni());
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
