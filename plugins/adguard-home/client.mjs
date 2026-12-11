/**
 * AdGuard Home — самодостаточный клиентский ESM-модуль плагина для Dementia Panel Runtime v2.
 * Все запросы выполняются только в API плагина /api/p/adguard-home.
 */

const DEFAULT_WEB_PORT = 8084;

const STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  not_installed: 'Не установлен',
};

const STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  not_installed: 'bg-soft text-muted',
};

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>',
  shieldOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m2 2 20 20"/><path d="M5 5a1 1 0 0 0-1 1v7c0 5 3.5 7.5 7.67 8.94a1 1 0 0 0 .67.01c2.35-.82 4.48-1.97 5.9-3.71"/><path d="M9.309 3.652A12.252 12.252 0 0 0 11.24 2.28a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1v7a9.784 9.784 0 0 1-.08 1.264"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>',
  external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',
};

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function icon(name, className) {
  return ICONS[name].replace('<svg ', `<svg class="${className}" `);
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'adguard-home')}`;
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

function formatHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

function webUrlFor(host, port) {
  return `http://${formatHost(host)}:${port}`;
}

function formatNumber(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return '—';
  return n.toLocaleString('ru-RU');
}

function parsePortInput(raw) {
  const num = Number(String(raw ?? '').trim());
  if (!Number.isInteger(num) || num < 1024 || num > 65535 || num === 3000) return null;
  return num;
}

const DEFAULT_ALLOWED_CLIENTS = [
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '::1',
  'fc00::/7',
];

function stringList(value) {
  return Array.isArray(value) ? value.filter((item) => typeof item === 'string') : [];
}

function effectiveAllowedClients(customEntries) {
  const result = [];
  const seen = new Set();
  for (const value of [...DEFAULT_ALLOWED_CLIENTS, ...stringList(customEntries)]) {
    const key = value.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(value);
    }
  }
  return result;
}

function renderAccessSection({ serverId, state, saved, draft, readOnly, busy, wide = false }) {
  const custom = stringList(state?.custom_allowed_clients ?? saved?.custom_allowed_clients);
  const effective = effectiveAllowedClients(custom);
  const actual = Array.isArray(state?.allowed_clients) ? stringList(state.allowed_clients) : null;
  const openResolver = state?.access_restricted === false || (actual !== null && actual.length === 0);
  const unknown = actual === null;
  const shown = actual !== null && actual.length > 0 ? actual : effective;
  const draftValue = draft ?? custom.join('\n');
  const broad = custom.some((value) => value === '0.0.0.0/0' || value === '::/0');
  const tone = openResolver ? 'border-line bg-bad-soft' : unknown ? 'border-line bg-warn-soft' : 'border-line bg-paper';
  const badge = openResolver
    ? '<span class="rounded-full bg-bad-soft px-2.5 py-1 text-xs font-semibold text-bad">Open resolver</span>'
    : unknown
      ? '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Доступ не проверен</span>'
      : '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Доступ ограничен</span>';
  const message = openResolver
    ? 'Критично: список allowed_clients пуст, поэтому DNS отвечает любому адресу в интернете и может использоваться для amplification-атак. Нажмите кнопку ниже, чтобы закрыть резолвер.'
    : unknown
      ? 'Не удалось прочитать фактический список доступа AdGuard Home. Проверьте статус ноды; не используйте сервер как публичный открытый резолвер.'
      : 'Порт 53 опубликован на сетевых интерфейсах ноды, но AdGuard Home отвечает только клиентам из allowed_clients. Базово разрешены loopback и частные/VPN-подсети.';
  const broadWarning = broad
    ? '<p class="mt-2 text-xs font-semibold text-bad">В списке есть 0.0.0.0/0 или ::/0 — это снова делает резолвер публичным. Оставляйте такие записи только осознанно.</p>'
    : '';
  const editor = readOnly ? '' : `<label class="mt-2 block text-xs text-muted">
      <span>Дополнительные IP/CIDR клиентов (по одному в строке или через запятую):</span>
      <textarea rows="3" data-access-input="${Number(serverId)}" ${busy ? 'disabled' : ''} class="mt-1 w-full rounded-lg border border-line bg-paper px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-50" placeholder="203.0.113.10&#10;198.51.100.0/24">${esc(draftValue)}</textarea>
    </label>
    <div class="mt-2 flex flex-wrap items-center gap-2">
      <button type="button" data-access-save="${Number(serverId)}" ${busy ? 'disabled' : ''} class="min-h-10 inline-flex items-center rounded-lg border border-line bg-soft px-3 text-xs font-semibold text-ink btn-press disabled:opacity-50">
        ${openResolver ? 'Закрыть open resolver' : 'Сохранить доступ'}
      </button>
      <span class="text-xs text-faint">Базовые подсети добавляются автоматически и не требуют ввода.</span>
    </div>`;

  return `<div class="rounded-lg border ${tone} px-3 py-2${wide ? ' sm:col-span-2' : ''}">
    <div class="flex flex-wrap items-center gap-2">
      <div class="min-w-0 flex-1 text-xs font-semibold text-ink">Доступ к DNS (allowed_clients)</div>
      ${badge}
    </div>
    <p class="mt-1 text-xs ${openResolver ? 'font-semibold text-bad' : 'text-muted'}">${esc(message)}</p>
    ${broadWarning}
    <div class="mt-2 rounded-lg border border-line bg-soft px-2.5 py-2">
      <div class="text-xs text-faint">Эффективный список</div>
      <code class="mt-1 block break-all font-mono text-xs text-ink">${esc(shown.join(', '))}</code>
    </div>
    ${editor}
  </div>`;
}

function renderWebBindControl({ serverId = null, checked = false, readOnly = false, busy = false }) {
  const attribute = serverId === null || serverId === undefined
    ? 'data-bind-local-input'
    : `data-bind-local-input="${Number(serverId)}"`;
  const stateText = checked
    ? 'Веб-админка привязана к 127.0.0.1 ноды и не открывается в фаерволе. Для доступа используйте VPN или SSH-туннель (например, ssh -L <порт>:127.0.0.1:<порт> user@node).'
    : 'Внимание: веб-админка доступна по открытому HTTP на всех интерфейсах (0.0.0.0). Basic Auth отправляет логин и пароль без шифрования; используйте VPN или SSH-туннель либо включите локальную привязку.';
  return `<div class="rounded-lg border ${checked ? 'border-line bg-paper' : 'border-line bg-warn-soft'} px-3 py-2">
    <label class="flex items-start gap-2 text-xs font-semibold text-ink">
      <input type="checkbox" ${attribute} ${checked ? 'checked' : ''} ${readOnly || busy ? 'disabled' : ''} class="mt-0.5 h-4 w-4 rounded border-line text-brand disabled:opacity-50" />
      <span>${esc('Веб-админка только на localhost ноды (127.0.0.1)')}</span>
    </label>
    <p class="mt-1 text-xs ${checked ? 'text-muted' : 'font-semibold text-warn'}">${esc(stateText)}</p>
    <p class="mt-1 text-xs text-faint">${esc('Настройка применяется при установке или пересоздании контейнера.')}</p>
  </div>`;
}

function actionLabel(state) {
  if (state?.status === 'running') return 'Перезапустить';
  if (state?.status === 'stopped') return 'Восстановить';
  return 'Установить AdGuard Home';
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

function renderStatsBar(stats) {
  if (!stats) return '';
  return `<div class="grid grid-cols-3 gap-2">
    <div class="rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">Запросов (24ч)</div>
      <div class="mt-0.5 font-mono text-sm font-semibold tabular-nums text-ink">${esc(formatNumber(stats.queries))}</div>
    </div>
    <div class="rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">Заблокировано</div>
      <div class="mt-0.5 font-mono text-sm font-semibold tabular-nums text-ok">${esc(formatNumber(stats.blocked))} <span class="text-xs font-normal text-muted">(${esc(stats.blocked_percent)}%)</span></div>
    </div>
    <div class="rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">Отклик DNS</div>
      <div class="mt-0.5 font-mono text-sm font-semibold tabular-nums text-ink">${stats.avg_ms !== null && stats.avg_ms !== undefined ? `${esc(stats.avg_ms)} мс` : '—'}</div>
    </div>
  </div>`;
}

function renderProtectionBadge(state) {
  if (!state || state.status !== 'running' || typeof state.protection_enabled !== 'boolean') return '';
  return state.protection_enabled
    ? '<span class="rounded-full bg-ok-soft px-2.5 py-1 text-xs font-semibold text-ok">Защита вкл</span>'
    : '<span class="rounded-full bg-warn-soft px-2.5 py-1 text-xs font-semibold text-warn">Защита на паузе</span>';
}

export function mount(container, ctx) {
  let destroyed = false;
  const statuses = new Map();
  const overview = new Map();
  const busy = new Map();
  const errors = new Map();
  const passwords = new Map();
  const portDrafts = new Map();
  const bindLocalDrafts = new Map();
  const accessDrafts = new Map();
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
    ]).map((parts) => JSON.stringify(parts)).join('|');
  }

  function savedEntry(server) {
    return overview.get(server.id) || null;
  }

  function isInstalled(server) {
    const state = statuses.get(server.id);
    if (state) return state.status !== 'not_installed';
    return Boolean(savedEntry(server)?.installed);
  }

  function effectivePort(server) {
    const state = statuses.get(server.id);
    if (state?.web_port) return state.web_port;
    const saved = savedEntry(server);
    if (saved?.installed && saved.web_port) return saved.web_port;
    return portDrafts.get(server.id) ?? DEFAULT_WEB_PORT;
  }

  function effectiveBindLocal(server) {
    if (bindLocalDrafts.has(server.id)) return Boolean(bindLocalDrafts.get(server.id));
    const state = statuses.get(server.id);
    if (typeof state?.web_bind_local === 'boolean') return state.web_bind_local;
    const saved = savedEntry(server);
    if (typeof saved?.web_bind_local === 'boolean') return saved.web_bind_local;
    return false;
  }

  function statusPresentation(server) {
    const state = statuses.get(server.id);
    if (state) {
      return {
        label: STATUS_LABEL[state.status] || state.status,
        className: STATUS_CLASS[state.status] || 'bg-soft text-muted',
      };
    }
    return savedEntry(server)?.installed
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

  function renderField(label, value, extraHtml = '') {
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 flex min-w-0 items-center gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${extraHtml}
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  async function checkStatus(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'refresh');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, {
        installed: value.status !== 'not_installed',
        web_port: value.web_port,
        admin_user: value.admin_user,
        has_password: value.has_password,
        custom_allowed_clients: value.custom_allowed_clients,
        web_bind_local: Boolean(value.web_bind_local),
      });
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки AdGuard Home');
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
    const installed = isInstalled(server);
    let chosenPort = effectivePort(server);
    if (!installed) {
      const parsedPort = parsePortInput(portDrafts.get(server.id) ?? DEFAULT_WEB_PORT);
      if (!parsedPort) {
        const msg = 'Порт веб-интерфейса должен быть от 1024 до 65535 (кроме 3000)';
        errors.set(server.id, msg);
        ctx.toast?.(msg, 'error');
        render();
        return;
      }
      chosenPort = parsedPort;
    }

    if (state?.status === 'running') {
      const confirmed = await ctx.confirm?.({
        title: 'Перезапустить AdGuard Home?',
        message: 'Контейнер AdGuard Home будет пересоздан с актуальным образом. Разрешение DNS кратковременно прервётся; фильтры, логин и пароль сохранятся.',
        confirmLabel: 'Перезапустить',
      });
      if (!confirmed) return;
    }

    const bindLocal = effectiveBindLocal(server);
    busy.set(server.id, 'install');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify({ web_port: chosenPort, web_bind_local: bindLocal }),
      });
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, {
        installed: true,
        web_port: value.web_port,
        admin_user: value.admin_user,
        has_password: value.has_password,
        custom_allowed_clients: value.custom_allowed_clients,
        web_bind_local: Boolean(value.web_bind_local),
      });
      bindLocalDrafts.set(server.id, Boolean(value.web_bind_local));
      if (value.created_password) {
        passwords.set(server.id, value.created_password);
      }
      ctx.toast?.(`AdGuard Home готов к работе на «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка установки AdGuard Home';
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

  async function toggleProtection(server) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    if (!state || typeof state.protection_enabled !== 'boolean') return;
    const target = !state.protection_enabled;
    busy.set(server.id, 'protection');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/protection`, {
        method: 'POST',
        body: JSON.stringify({ enabled: target }),
      });
      if (destroyed) return;
      statuses.set(server.id, value);
      ctx.toast?.(target ? 'Защита AdGuard Home включена' : 'Защита AdGuard Home приостановлена', 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось переключить защиту';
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

  async function saveAccess(server) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    const saved = savedEntry(server);
    const draft = accessDrafts.get(server.id) ?? stringList(state?.custom_allowed_clients ?? saved?.custom_allowed_clients).join('\n');
    busy.set(server.id, 'access');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/access`, {
        method: 'POST',
        body: JSON.stringify({ custom_clients: draft }),
      });
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, {
        installed: true,
        web_port: value.web_port,
        admin_user: value.admin_user,
        has_password: value.has_password,
        custom_allowed_clients: value.custom_allowed_clients,
        web_bind_local: Boolean(value.web_bind_local),
      });
      accessDrafts.set(server.id, stringList(value.custom_allowed_clients).join('\n'));
      ctx.toast?.(`Доступ к DNS на «${server.name}» ограничен`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось обновить доступ к DNS';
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

  async function revealPassword(server) {
    if (passwords.has(server.id)) {
      passwords.delete(server.id);
      render();
      return;
    }
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/credentials`);
      if (destroyed) return;
      if (!data.password) {
        ctx.toast?.('Пароль не сохранён в панели (возможно, он был изменён вручную)', 'error');
        return;
      }
      passwords.set(server.id, data.password);
      render();
    } catch (err) {
      if (!destroyed) {
        ctx.toast?.(err instanceof Error ? err.message : 'Не удалось получить пароль', 'error');
      }
    }
  }

  async function remove(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: `Удалить AdGuard Home с «${server.name}»?`,
      message: 'Контейнер, настройки фильтров и правила фаервола будут удалены с ноды. Если панель отключала DNSStubListener в systemd-resolved, исходная конфигурация будет восстановлена.',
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
        container: 'missing',
        web_port: DEFAULT_WEB_PORT,
        dns_port: 53,
        web_url: webUrlFor(server.host, DEFAULT_WEB_PORT),
        dns_address: server.host,
        admin_user: 'admin',
        has_password: false,
        version: null,
        protection_enabled: null,
        stats: null,
        web_bind_local: false,
      });
      overview.delete(server.id);
      passwords.delete(server.id);
      accessDrafts.delete(server.id);
      bindLocalDrafts.delete(server.id);
      ctx.toast?.(`AdGuard Home удалён с «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка удаления AdGuard Home';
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
    const installed = isInstalled(server);
    const port = effectivePort(server);
    const accessDraft = accessDrafts.get(server.id);
    const bindLocal = effectiveBindLocal(server);
    const url = state?.web_url || webUrlFor(server.host, port);
    const dnsAddress = state?.dns_address || server.host;
    const adminUser = state?.admin_user || saved?.admin_user || 'admin';
    const hasPassword = state ? Boolean(state.has_password) : Boolean(saved?.has_password);
    const shownPass = passwords.get(server.id) || null;
    const presentation = statusPresentation(server);
    const action = busy.get(server.id) || null;
    const error = errors.get(server.id) || '';

    const openLink = installed
      ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-интерфейс">${icon('external', 'h-4 w-4')}</a>`
      : '';

    const passSection = installed && !ctx.readOnly
      ? `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
          <div class="text-xs text-faint">Вход в веб-интерфейс</div>
          <div class="mt-1 flex min-w-0 items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(adminUser)} / ${shownPass ? esc(shownPass) : (hasPassword ? '••••••••••••••••' : 'не сохранён')}</code>
            ${hasPassword ? `<button type="button" data-reveal="${Number(server.id)}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPass ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
            ${shownPass ? copyButton('Пароль AdGuard Home', shownPass) : ''}
          </div>
        </div>`
      : '';

    const portPicker = !installed && !ctx.readOnly
      ? `<label class="flex items-center gap-2 text-xs text-muted">
          <span>Веб-порт:</span>
          <input type="number" min="1024" max="65535" data-port-input="${Number(server.id)}" value="${esc(portDrafts.get(server.id) ?? DEFAULT_WEB_PORT)}" ${action ? 'disabled' : ''} class="w-20 rounded-lg border border-line bg-paper px-2.5 py-1.5 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        </label>`
      : '';
    const bindControl = renderWebBindControl({ serverId: server.id, checked: bindLocal, readOnly: ctx.readOnly, busy: action });

    return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="AdGuard Home на ноде ${esc(server.name)}">
      <div class="flex flex-wrap items-start gap-2">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-open-server="${Number(server.id)}" class="min-w-0 truncate text-sm font-semibold text-ink hover:underline">${esc(server.name)}</button>
            <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${presentation.className}">${esc(presentation.label)}</span>
            ${renderProtectionBadge(state)}
            ${state?.version ? `<span class="font-mono text-xs text-faint">${esc(state.version)}</span>` : ''}
          </div>
          <div class="mt-1 truncate font-mono text-xs text-faint">${esc(server.host)}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
          <button type="button" data-check="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('refresh', `h-3.5 w-3.5 ${action === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          ${state?.status === 'running' && typeof state.protection_enabled === 'boolean' ? `<button type="button" data-protection="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon(state.protection_enabled ? 'shieldOff' : 'shield', 'h-3.5 w-3.5')}
            ${state.protection_enabled ? 'Пауза' : 'Включить'}
          </button>` : ''}
          <button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('shield', 'h-3.5 w-3.5')}
            ${esc(actionLabel(state))}
          </button>
          ${installed ? `<button type="button" data-remove="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>` : ''}
        </div>`}
      </div>
      <p class="text-xs text-muted">Сетевой DNS-блокировщик рекламы и трекеров (порт 53). Порт публикуется на интерфейсах ноды, но по умолчанию AdGuard Home отвечает только loopback и частным/VPN-подсетям из allowed_clients.</p>
      ${portPicker}
      ${bindControl}
      ${renderStatsBar(state?.stats)}
      ${installed ? `<div class="grid grid-cols-1 gap-2">
        ${renderField('DNS-сервер (UDP/TCP 53)', dnsAddress)}
        ${renderField('Веб-интерфейс', url, openLink)}
        ${passSection}
        ${renderAccessSection({ serverId: server.id, state, saved, draft: accessDraft, readOnly: ctx.readOnly, busy: action })}
      </div>` : ''}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-xs text-muted">${action === 'refresh' ? 'Проверка AdGuard Home по SSH…' : action === 'install' ? 'Установка и автонастройка AdGuard Home…' : action === 'protection' ? 'Переключение защиты AdGuard Home…' : action === 'access' ? 'Обновление списка доступа DNS…' : 'Удаление AdGuard Home…'}</p>` : ''}
    </section>`;
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const servers = localServers();
    lastFingerprint = fingerprint();
    if (servers.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых локальных серверов. Добавьте сервер в разделе «Серверы», чтобы установить AdGuard Home.
      </div>`;
      return;
    }
    container.innerHTML = `${overviewError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(overviewError)}</p>` : ''}
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">${servers.map(renderCard).join('')}</div>`;

    container.querySelectorAll('[data-open-server]').forEach((button) => {
      button.addEventListener('click', () => ctx.onOpenServer?.(Number(button.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-port-input]').forEach((input) => {
      input.addEventListener('input', () => {
        portDrafts.set(Number(input.getAttribute('data-port-input')), input.value);
      });
    });
    container.querySelectorAll('[data-bind-local-input]').forEach((input) => {
      input.addEventListener('change', () => {
        bindLocalDrafts.set(Number(input.getAttribute('data-bind-local-input')), input.checked);
        render();
      });
    });
    container.querySelectorAll('[data-access-input]').forEach((input) => {
      input.addEventListener('input', () => {
        accessDrafts.set(Number(input.getAttribute('data-access-input')), input.value);
      });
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
    container.querySelectorAll('[data-access-save]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-access-save')));
        if (server) void saveAccess(server);
      });
    });
    container.querySelectorAll('[data-protection]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-protection')));
        if (server) void toggleProtection(server);
      });
    });
    container.querySelectorAll('[data-reveal]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = localServers().find((item) => item.id === Number(button.getAttribute('data-reveal')));
        if (server) void revealPassword(server);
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
        overview.set(row.id, {
          installed: Boolean(row.installed),
          web_port: row.web_port ?? DEFAULT_WEB_PORT,
          admin_user: row.admin_user || 'admin',
          has_password: Boolean(row.has_password),
          custom_allowed_clients: row.custom_allowed_clients,
          web_bind_local: Boolean(row.web_bind_local),
        });
      }
      overviewError = '';
    } catch (err) {
      if (!destroyed) overviewError = err instanceof Error ? err.message : 'Не удалось загрузить состояние AdGuard Home';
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
  let shownPassword = null;
  let portDraft = String(DEFAULT_WEB_PORT);
  let bindLocalDraft = null;
  let accessDraft = null;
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
    return JSON.stringify([server.id, server.name, server.host, server.status, server.remote_panel_id ?? '']);
  }

  const initialServer = currentServer();
  const remote = isRemote(initialServer);
  const canUseSsh = !ctx.readOnly && !remote;
  let busy = canUseSsh ? 'refresh' : null;

  function isInstalled() {
    if (state) return state.status !== 'not_installed';
    return Boolean(saved?.installed);
  }

  function effectiveBindLocal() {
    if (bindLocalDraft !== null) return Boolean(bindLocalDraft);
    if (typeof state?.web_bind_local === 'boolean') return state.web_bind_local;
    if (typeof saved?.web_bind_local === 'boolean') return saved.web_bind_local;
    return false;
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
  }

  function renderField(label, value, extraHtml = '') {
    return `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="mt-1 flex min-w-0 items-center gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${extraHtml}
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
      if (saved?.web_port) portDraft = String(saved.web_port);
      if (bindLocalDraft === null) bindLocalDraft = Boolean(saved?.web_bind_local);
      if (accessDraft === null) accessDraft = stringList(saved?.custom_allowed_clients).join('\n');
    } catch (err) {
      if (!destroyed && !canUseSsh) error = err instanceof Error ? err.message : 'Не удалось загрузить состояние AdGuard Home';
    } finally {
      if (!destroyed) render();
    }
  }

  async function refresh(initial = false) {
    if (!canUseSsh || (!initial && busy)) return;
    const server = currentServer();
    busy = 'refresh';
    error = '';
    if (!initial) render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      state = value;
      saved = {
        installed: value.status !== 'not_installed',
        web_port: value.web_port,
        admin_user: value.admin_user,
        has_password: value.has_password,
        custom_allowed_clients: value.custom_allowed_clients,
        web_bind_local: Boolean(value.web_bind_local),
      };
      if (value.web_port) portDraft = String(value.web_port);
      bindLocalDraft = Boolean(value.web_bind_local);
      accessDraft = stringList(value.custom_allowed_clients).join('\n');
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки AdGuard Home';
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
    const installed = isInstalled();
    let chosenPort = state?.web_port || saved?.web_port || DEFAULT_WEB_PORT;
    if (!installed) {
      const parsedPort = parsePortInput(portDraft);
      if (!parsedPort) {
        error = 'Порт веб-интерфейса должен быть от 1024 до 65535 (кроме 3000)';
        ctx.toast?.(error, 'error');
        render();
        return;
      }
      chosenPort = parsedPort;
    }
    if (state?.status === 'running') {
      const confirmed = await ctx.confirm?.({
        title: 'Перезапустить AdGuard Home?',
        message: 'Контейнер AdGuard Home будет пересоздан с актуальным образом. Фильтры, логин и пароль сохранятся.',
        confirmLabel: 'Перезапустить',
      });
      if (!confirmed) return;
    }
    const bindLocal = effectiveBindLocal();
    busy = 'install';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify({ web_port: chosenPort, web_bind_local: bindLocal }),
      });
      if (destroyed) return;
      saved = {
        installed: true,
        web_port: state.web_port,
        admin_user: state.admin_user,
        has_password: state.has_password,
        custom_allowed_clients: state.custom_allowed_clients,
        web_bind_local: Boolean(state.web_bind_local),
      };
      accessDraft = stringList(state.custom_allowed_clients).join('\n');
      if (state.created_password) shownPassword = state.created_password;
      ctx.toast?.('AdGuard Home готов к работе', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка установки AdGuard Home';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function toggleProtection() {
    if (!canUseSsh || busy || !state || typeof state.protection_enabled !== 'boolean') return;
    const server = currentServer();
    const target = !state.protection_enabled;
    busy = 'protection';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}/protection`, {
        method: 'POST',
        body: JSON.stringify({ enabled: target }),
      });
      if (destroyed) return;
      ctx.toast?.(target ? 'Защита AdGuard Home включена' : 'Защита AdGuard Home приостановлена', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось переключить защиту';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function saveAccess() {
    if (!canUseSsh || busy) return;
    const server = currentServer();
    const draft = accessDraft ?? stringList(state?.custom_allowed_clients ?? saved?.custom_allowed_clients).join('\n');
    busy = 'access';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}/access`, {
        method: 'POST',
        body: JSON.stringify({ custom_clients: draft }),
      });
      if (destroyed) return;
      saved = {
        installed: true,
        web_port: state.web_port,
        admin_user: state.admin_user,
        has_password: state.has_password,
        custom_allowed_clients: state.custom_allowed_clients,
        web_bind_local: Boolean(state.web_bind_local),
      };
      accessDraft = stringList(state.custom_allowed_clients).join('\n');
      ctx.toast?.('Доступ к DNS ограничен', 'success');
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось обновить доступ к DNS';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function revealPassword() {
    if (shownPassword) {
      shownPassword = null;
      render();
      return;
    }
    const server = currentServer();
    try {
      const data = await apiFetch(ctx, `/servers/${server.id}/credentials`);
      if (destroyed) return;
      if (!data.password) {
        ctx.toast?.('Пароль не сохранён в панели', 'error');
        return;
      }
      shownPassword = data.password;
      render();
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Не удалось получить пароль', 'error');
    }
  }

  async function remove() {
    if (!canUseSsh || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Удалить AdGuard Home?',
      message: 'Контейнер, фильтры и правила фаервола будут удалены с ноды. Настройки systemd-resolved (если менялись) будут восстановлены.',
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
        container: 'missing',
        web_port: DEFAULT_WEB_PORT,
        dns_port: 53,
        web_url: webUrlFor(server.host, DEFAULT_WEB_PORT),
        dns_address: server.host,
        admin_user: 'admin',
        has_password: false,
        version: null,
        protection_enabled: null,
        stats: null,
        web_bind_local: false,
      };
      saved = null;
      shownPassword = null;
      accessDraft = null;
      bindLocalDraft = null;
      ctx.toast?.('AdGuard Home удалён', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка удаления AdGuard Home';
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
    const installed = isInstalled();
    const port = state?.web_port || saved?.web_port || DEFAULT_WEB_PORT;
    const bindLocal = effectiveBindLocal();
    const bindControl = renderWebBindControl({ serverId: null, checked: bindLocal, readOnly: ctx.readOnly, busy });
    const url = state?.web_url || webUrlFor(server.host, port);
    const adminUser = state?.admin_user || saved?.admin_user || 'admin';
    const hasPassword = state ? Boolean(state.has_password) : Boolean(saved?.has_password);
    const statusLabel = state ? STATUS_LABEL[state.status] : saved?.installed ? 'Статус не проверен' : 'Не установлен';
    const statusClass = state ? STATUS_CLASS[state.status] : saved?.installed ? 'bg-warn-soft text-warn' : 'bg-soft text-muted';

    const openLink = installed
      ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-интерфейс">${icon('external', 'h-4 w-4')}</a>`
      : '';

    container.innerHTML = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="AdGuard Home">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-2 min-w-0">
          ${icon('shield', 'w-4 h-4 text-brand flex-shrink-0')}
          <h3 class="font-semibold text-sm text-ink">AdGuard Home</h3>
        </div>
        <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${statusClass}">${esc(statusLabel)}</span>
        ${renderProtectionBadge(state)}
        ${state?.version ? `<span class="font-mono text-xs text-faint">${esc(state.version)}</span>` : ''}
        ${ctx.readOnly || remote ? '' : `<div class="flex flex-wrap gap-2 ml-auto">
          <button type="button" data-action="refresh" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''} aria-label="Проверить статус AdGuard Home">
            ${icon('refresh', `h-3.5 w-3.5 ${busy === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          ${state?.status === 'running' && typeof state.protection_enabled === 'boolean' ? `<button type="button" data-action="protection" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon(state.protection_enabled ? 'shieldOff' : 'shield', 'h-3.5 w-3.5')}
            ${state.protection_enabled ? 'Пауза' : 'Включить'}
          </button>` : ''}
          <button type="button" data-action="install" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('shield', 'h-3.5 w-3.5')}
            ${esc(actionLabel(state))}
          </button>
          ${installed ? `<button type="button" data-action="remove" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>` : ''}
        </div>`}
      </div>

      ${remote ? `<p class="text-xs text-muted">Нода партнёра управляется владельцем и не имеет SSH-доступа для установки AdGuard Home.</p>` : `
        <p class="text-xs text-muted">Сетевой DNS-блокировщик рекламы и трекеров (порт 53). Автоматически настраивает логин, пароль и allowed_clients: по умолчанию DNS доступен только loopback и частным/VPN-подсетям, а не всему интернету.</p>
        ${!installed && !ctx.readOnly ? `<label class="flex items-center gap-2 text-xs text-muted">
          <span>Веб-порт:</span>
          <input type="number" min="1024" max="65535" data-port-input value="${esc(portDraft)}" ${busy ? 'disabled' : ''} class="w-20 rounded-lg border border-line bg-paper px-2.5 py-1.5 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        </label>` : ''}
        ${bindControl}
        ${renderStatsBar(state?.stats)}
        ${installed ? `<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
          ${renderField('DNS-сервер (UDP/TCP 53)', state?.dns_address || server.host)}
          ${renderField('Веб-интерфейс', url, openLink)}
          ${renderAccessSection({ serverId: server.id, state, saved, draft: accessDraft, readOnly: ctx.readOnly, busy, wide: true })}
          ${!ctx.readOnly ? `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2 sm:col-span-2">
            <div class="text-xs text-faint">Вход в веб-интерфейс</div>
            <div class="mt-1 flex min-w-0 items-center gap-2">
              <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(adminUser)} / ${shownPassword ? esc(shownPassword) : (hasPassword ? '••••••••••••••••' : 'не сохранён')}</code>
              ${hasPassword ? `<button type="button" data-action="reveal" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPassword ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
              ${shownPassword ? copyButton('Пароль AdGuard Home', shownPassword) : ''}
            </div>
          </div>` : ''}
        </div>` : ''}
        ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
        ${busy ? `<p role="status" class="text-xs text-muted">${busy === 'refresh' ? 'Проверка AdGuard Home по SSH…' : busy === 'install' ? 'Установка и автонастройка AdGuard Home…' : busy === 'protection' ? 'Переключение защиты AdGuard Home…' : busy === 'access' ? 'Обновление списка доступа DNS…' : 'Удаление AdGuard Home…'}</p>` : ''}
      `}
    </section>`;

    container.querySelector('[data-port-input]')?.addEventListener('input', (e) => {
      portDraft = e.target.value;
    });
    container.querySelector('[data-bind-local-input]')?.addEventListener('change', (e) => {
      bindLocalDraft = e.target.checked;
      render();
    });
    container.querySelector('[data-access-input]')?.addEventListener('input', (e) => {
      accessDraft = e.target.value;
    });
    container.querySelector('[data-access-save]')?.addEventListener('click', () => void saveAccess());
    container.querySelector('[data-action="refresh"]')?.addEventListener('click', () => void refresh(false));
    container.querySelector('[data-action="install"]')?.addEventListener('click', () => void install());
    container.querySelector('[data-action="protection"]')?.addEventListener('click', () => void toggleProtection());
    container.querySelector('[data-action="reveal"]')?.addEventListener('click', () => void revealPassword());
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
  if (canUseSsh) void refresh(true);
  const timer = setInterval(() => {
    if (!destroyed && serverFingerprint() !== lastServerFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}
