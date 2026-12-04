/**
 * Stalwart Mail — самодостаточный клиентский ESM-модуль плагина для Dementia Panel Runtime v2.
 * Все запросы выполняются только в API плагина /api/p/stalwart-mail.
 */

const DEFAULT_ADMIN_PORT = 8085;
const DEFAULT_WEBMAIL_PORT = 8086;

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
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>',
  external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',
};

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function icon(name, className) {
  return ICONS[name].replace('<svg ', `<svg class="${className}" `);
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'stalwart-mail')}`;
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

function actionLabel(state) {
  if (state?.status === 'running') return 'Перезапустить';
  if (state?.status === 'stopped' || state?.status === 'partial') return 'Восстановить';
  return 'Установить Stalwart';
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

function renderPort25Banner(report) {
  if (!report) return '';
  if (report.outbound_25_open) {
    return `<div class="rounded-lg border border-line bg-ok-soft px-3 py-2 text-xs text-ok">
      Исходящий порт 25 открыт (подключение к <span class="font-mono">${esc(report.tested_host || 'MX')}</span> успешно). Нода готова к отправке почты.
    </div>`;
  }
  return `<div class="rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
    Исходящий порт 25 заблокирован у VPS-провайдера. Входящие письма и клиентская отправка (465/587) будут работать, но для доставки наружу попросите поддержку хостера открыть порт 25 (или настройте SMTP Relay в Stalwart).
  </div>`;
}

function renderDnsReport(report) {
  if (!report) return '';
  const items = [
    ['A / AAAA', report.a],
    ['MX', report.mx],
    ['SPF', report.spf],
    ['DMARC', report.dmarc],
    ['PTR (rDNS)', report.ptr],
  ];
  return `<div class="rounded-lg border border-line bg-paper p-3 space-y-2">
    <div class="text-xs font-semibold text-ink">Проверка DNS для <span class="font-mono">${esc(report.domain)}</span></div>
    <div class="flex flex-wrap gap-1.5">
      ${items.map(([label, item]) => `<span class="rounded-full px-2.5 py-1 text-xs font-semibold ${item?.ok ? 'bg-ok-soft text-ok' : 'bg-warn-soft text-warn'}">${esc(label)}: ${item?.ok ? 'OK' : 'не найдено'}</span>`).join('')}
    </div>
  </div>`;
}

function renderDnsTable(records, makeCopyBtn) {
  if (!Array.isArray(records) || records.length === 0) return '';
  return `<details class="rounded-lg border border-line bg-paper px-3 py-2">
    <summary class="cursor-pointer select-none text-xs font-semibold text-ink">DNS-записи для домена (${records.length}) и настройка сжатия / S3</summary>
    <div class="mt-2.5 space-y-2">
      ${records.map((rec) => `<div class="rounded-lg border border-line bg-card px-2.5 py-2 space-y-1">
        <div class="flex items-center justify-between gap-2">
          <div class="flex items-center gap-2 min-w-0">
            <span class="rounded bg-soft px-1.5 py-0.5 font-mono text-xs font-semibold text-ink">${esc(rec.type)}</span>
            <code class="truncate font-mono text-xs text-muted">${esc(rec.name)}</code>
          </div>
          ${makeCopyBtn(`${rec.type} ${rec.name}`, rec.value)}
        </div>
        <code class="block break-all font-mono text-xs text-ink">${esc(rec.value)}</code>
        <div class="text-xs text-faint">${esc(rec.note)}</div>
      </div>`).join('')}
      <p class="text-xs text-muted">
        DKIM-ключ создаётся автоматически при добавлении домена в веб-админке Stalwart (<span class="font-mono">Management → Domains</span>).
        Для автоматического сжатия вложений и выгрузки в облако откройте <span class="font-mono">Settings → Email → Storage</span> (выберите сжатие <span class="font-mono">zstd</span>) и <span class="font-mono">Settings → Storage → Blob Store</span> (подключите S3-бакет: R2, B2, MinIO, Yandex S3).
      </p>
    </div>
  </details>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  const statuses = new Map();
  const overview = new Map();
  const busy = new Map();
  const errors = new Map();
  const passwords = new Map();
  const port25Reports = new Map();
  const dnsReports = new Map();
  const drafts = new Map();
  const copyItems = new Map();
  let overviewError = '';
  let lastFingerprint = null;

  const localServers = () => allServers(ctx).filter((server) => !isRemote(server));

  function getDraft(serverId) {
    if (!drafts.has(serverId)) {
      drafts.set(serverId, {
        mail_domain: '',
        mail_host: '',
        admin_port: String(DEFAULT_ADMIN_PORT),
        webmail_enabled: true,
        webmail_port: String(DEFAULT_WEBMAIL_PORT),
      });
    }
    return drafts.get(serverId);
  }

  function fingerprint() {
    return localServers().map((server) => [server.id, server.name, server.host, server.status])
      .map((parts) => JSON.stringify(parts)).join('|');
  }

  function savedEntry(server) {
    return overview.get(server.id) || null;
  }

  function isInstalled(server) {
    const state = statuses.get(server.id);
    if (state) return state.status !== 'not_installed';
    return Boolean(savedEntry(server)?.installed);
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
      return `<button type="button" disabled class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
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
      overview.set(server.id, { ...value, installed: value.status !== 'not_installed' });
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки Stalwart Mail');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function checkPort25(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'port25');
    errors.delete(server.id);
    render();
    try {
      const report = await apiFetch(ctx, `/servers/${server.id}/check-port25`, { method: 'POST' });
      if (destroyed) return;
      port25Reports.set(server.id, report);
      ctx.toast?.(report.outbound_25_open ? 'Исходящий порт 25 открыт' : 'Исходящий порт 25 заблокирован хостером', report.outbound_25_open ? 'success' : 'error');
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки порта 25');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function checkDns(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'dns');
    errors.delete(server.id);
    render();
    try {
      const report = await apiFetch(ctx, `/servers/${server.id}/dns-check`);
      if (destroyed) return;
      dnsReports.set(server.id, report);
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки DNS');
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
    const saved = savedEntry(server);
    const installed = isInstalled(server);
    const draft = getDraft(server.id);

    const payload = installed
      ? {
          mail_domain: state?.mail_domain || saved?.mail_domain,
          mail_host: state?.mail_host || saved?.mail_host,
          admin_port: state?.admin_port || saved?.admin_port || DEFAULT_ADMIN_PORT,
          webmail_enabled: state ? state.webmail_enabled : Boolean(saved?.webmail_enabled),
          webmail_port: state?.webmail_port || saved?.webmail_port || DEFAULT_WEBMAIL_PORT,
        }
      : {
          mail_domain: draft.mail_domain.trim(),
          mail_host: draft.mail_host.trim() || (draft.mail_domain.trim() ? `mail.${draft.mail_domain.trim()}` : ''),
          admin_port: Number(draft.admin_port),
          webmail_enabled: Boolean(draft.webmail_enabled),
          webmail_port: Number(draft.webmail_port),
        };

    if (!payload.mail_domain) {
      const msg = 'Укажите почтовый домен (например, company.com)';
      errors.set(server.id, msg);
      ctx.toast?.(msg, 'error');
      render();
      return;
    }

    if (state?.status === 'running') {
      const confirmed = await ctx.confirm?.({
        title: 'Перезапустить Stalwart Mail?',
        message: 'Контейнеры Stalwart Mail будут пересозданы с актуальным образом. Почта, домены, ящики и настройки сохранятся.',
        confirmLabel: 'Перезапустить',
      });
      if (!confirmed) return;
    }

    busy.set(server.id, 'install');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, { ...value, installed: true });
      if (value.created_password) passwords.set(server.id, value.created_password);
      ctx.toast?.(`Stalwart Mail готов к настройке на «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка установки Stalwart Mail';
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
        ctx.toast?.('Начальный пароль не найден (проверьте docker logs dementia-stalwart на ноде)', 'error');
        return;
      }
      passwords.set(server.id, data.password);
      render();
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Не удалось получить пароль', 'error');
    }
  }

  async function remove(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: `Удалить Stalwart Mail с «${server.name}»?`,
      message: 'Контейнеры Stalwart Mail / SnappyMail, почтовые данные на ноде (/opt/dementia-stalwart) и созданные панелью правила фаервола будут удалены безвозвратно.',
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
      statuses.delete(server.id);
      overview.delete(server.id);
      passwords.delete(server.id);
      dnsReports.delete(server.id);
      ctx.toast?.(`Stalwart Mail удалён с «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка удаления Stalwart Mail';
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
    const info = state || saved;
    const installed = isInstalled(server);
    const draft = getDraft(server.id);
    const presentation = statusPresentation(server);
    const action = busy.get(server.id) || null;
    const error = errors.get(server.id) || '';
    const shownPass = passwords.get(server.id) || null;

    const adminOpen = info?.admin_url
      ? `<a href="${esc(info.admin_url)}" target="_blank" rel="noopener noreferrer" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-админку">${icon('external', 'h-4 w-4')}</a>`
      : '';
    const webmailOpen = info?.webmail_url
      ? `<a href="${esc(info.webmail_url)}" target="_blank" rel="noopener noreferrer" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-почту">${icon('external', 'h-4 w-4')}</a>`
      : '';

    const setupForm = !installed && !ctx.readOnly
      ? `<div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5 rounded-xl border border-line bg-paper p-3">
          <label class="space-y-1 text-xs text-muted">
            <span>Почтовый домен</span>
            <input type="text" placeholder="company.com" data-field="mail_domain" data-server="${Number(server.id)}" value="${esc(draft.mail_domain)}" ${action ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <label class="space-y-1 text-xs text-muted">
            <span>Hostname почтового сервера</span>
            <input type="text" placeholder="mail.company.com" data-field="mail_host" data-server="${Number(server.id)}" value="${esc(draft.mail_host)}" ${action ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <label class="space-y-1 text-xs text-muted">
            <span>Порт веб-админки Stalwart</span>
            <input type="number" min="1024" max="65535" data-field="admin_port" data-server="${Number(server.id)}" value="${esc(draft.admin_port)}" ${action ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <div class="space-y-1 text-xs text-muted">
            <label class="inline-flex items-center gap-2 cursor-pointer text-ink">
              <input type="checkbox" data-field="webmail_enabled" data-server="${Number(server.id)}" ${draft.webmail_enabled ? 'checked' : ''} ${action ? 'disabled' : ''} class="rounded border-line" />
              <span>Веб-почта SnappyMail</span>
            </label>
            <input type="number" min="1024" max="65535" placeholder="8086" data-field="webmail_port" data-server="${Number(server.id)}" value="${esc(draft.webmail_port)}" ${action || !draft.webmail_enabled ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-40" />
          </div>
        </div>`
      : '';

    return `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="Stalwart Mail на ноде ${esc(server.name)}">
      <div class="flex flex-wrap items-start gap-2">
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-open-server="${Number(server.id)}" class="min-w-0 truncate text-sm font-semibold text-ink hover:underline">${esc(server.name)}</button>
            <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${presentation.className}">${esc(presentation.label)}</span>
            ${installed && info?.mail_domain ? `<span class="font-mono text-xs text-muted">${esc(info.mail_domain)}</span>` : ''}
          </div>
          <div class="mt-1 truncate font-mono text-xs text-faint">${esc(server.host)}</div>
        </div>
        ${ctx.readOnly ? '' : `<div class="flex flex-wrap gap-2">
          <button type="button" data-check="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('refresh', `h-3.5 w-3.5 ${action === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          <button type="button" data-port25="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            ${icon('globe', 'h-3.5 w-3.5')}
            Порт 25
          </button>
          ${installed && info?.mail_domain ? `<button type="button" data-dns="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            DNS
          </button>` : ''}
          <button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('mail', 'h-3.5 w-3.5')}
            ${esc(actionLabel(state))}
          </button>
          ${installed ? `<button type="button" data-remove="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>` : ''}
        </div>`}
      </div>
      <p class="text-xs text-muted">Корпоративный почтовый сервер Stalwart (SMTP/IMAP/JMAP, zstd-сжатие и дедупликация вложений, подключение S3).</p>
      ${setupForm}
      ${renderPort25Banner(port25Reports.get(server.id))}
      ${renderDnsReport(dnsReports.get(server.id))}
      ${installed && info ? `<div class="grid grid-cols-1 gap-2">
        ${renderField('Веб-админка Stalwart', info.admin_url, adminOpen)}
        ${!ctx.readOnly ? `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
          <div class="text-xs text-faint">Вход в веб-админку (начальный пароль)</div>
          <div class="mt-1 flex min-w-0 items-center gap-2">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">admin / ${shownPass ? esc(shownPass) : (info.has_password ? '••••••••••••••••' : 'см. docker logs dementia-stalwart')}</code>
            ${info.has_password ? `<button type="button" data-reveal="${Number(server.id)}" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPass ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
            ${shownPass ? copyButton('Пароль Stalwart', shownPass) : ''}
          </div>
        </div>` : ''}
        ${info.webmail_url ? renderField('Веб-почта SnappyMail (админка: /?admin)', info.webmail_url, webmailOpen) : ''}
        ${renderField('IMAP / SMTP для клиентов', `${info.mail_host || server.host} — IMAP 993 (SSL), SMTP 465 (SSL) / 587 (STARTTLS)`)}
      </div>
      ${renderDnsTable(info.dns_records, copyButton)}` : ''}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-xs text-muted">${action === 'refresh' ? 'Проверка Stalwart Mail по SSH…' : action === 'install' ? 'Установка Stalwart Mail…' : action === 'port25' ? 'Проверка исходящего порта 25…' : action === 'dns' ? 'Проверка DNS-записей…' : 'Удаление Stalwart Mail…'}</p>` : ''}
    </section>`;
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    const servers = localServers();
    lastFingerprint = fingerprint();
    if (servers.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых локальных серверов. Добавьте сервер в разделе «Серверы», чтобы установить Stalwart Mail.
      </div>`;
      return;
    }
    container.innerHTML = `${overviewError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(overviewError)}</p>` : ''}
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">${servers.map(renderCard).join('')}</div>`;

    container.querySelectorAll('[data-open-server]').forEach((btn) => {
      btn.addEventListener('click', () => ctx.onOpenServer?.(Number(btn.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-field]').forEach((input) => {
      const handler = () => {
        const sid = Number(input.getAttribute('data-server'));
        const field = input.getAttribute('data-field');
        const draft = getDraft(sid);
        if (input.type === 'checkbox') {
          draft[field] = input.checked;
          render();
        } else {
          draft[field] = input.value;
        }
      };
      input.addEventListener(input.type === 'checkbox' ? 'change' : 'input', handler);
    });
    container.querySelectorAll('[data-check]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-check')));
        if (s) void checkStatus(s);
      });
    });
    container.querySelectorAll('[data-port25]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-port25')));
        if (s) void checkPort25(s);
      });
    });
    container.querySelectorAll('[data-dns]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-dns')));
        if (s) void checkDns(s);
      });
    });
    container.querySelectorAll('[data-install]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-install')));
        if (s) void install(s);
      });
    });
    container.querySelectorAll('[data-reveal]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-reveal')));
        if (s) void revealPassword(s);
      });
    });
    container.querySelectorAll('[data-remove]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-remove')));
        if (s) void remove(s);
      });
    });
    container.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const item = copyItems.get(btn.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
  }

  async function loadOverview() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      overview.clear();
      for (const row of data.servers || []) overview.set(row.id, row);
      overviewError = '';
    } catch (err) {
      if (!destroyed) overviewError = err instanceof Error ? err.message : 'Не удалось загрузить состояние Stalwart Mail';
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
  let port25Report = null;
  let dnsReport = null;
  let error = '';
  let lastFingerprint = null;
  const copyItems = new Map();
  const draft = {
    mail_domain: '',
    mail_host: '',
    admin_port: String(DEFAULT_ADMIN_PORT),
    webmail_enabled: true,
    webmail_port: String(DEFAULT_WEBMAIL_PORT),
  };

  function currentServer() {
    const base = ctx.server || {};
    if (typeof ctx.getServer === 'function') return ctx.getServer() || base;
    return allServers(ctx).find((item) => item.id === base.id) || base;
  }

  function serverFingerprint() {
    const s = currentServer();
    return JSON.stringify([s.id, s.name, s.host, s.status, s.remote_panel_id ?? '']);
  }

  const initialServer = currentServer();
  const remote = isRemote(initialServer);
  const canUseSsh = !ctx.readOnly && !remote;
  let busy = canUseSsh ? 'refresh' : null;

  function isInstalled() {
    if (state) return state.status !== 'not_installed';
    return Boolean(saved?.installed);
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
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
    } catch (err) {
      if (!destroyed && !canUseSsh) error = err instanceof Error ? err.message : 'Не удалось загрузить состояние Stalwart Mail';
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
      state = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      saved = { ...state, installed: state.status !== 'not_installed' };
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки Stalwart Mail';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function checkPort25() {
    if (!canUseSsh || busy) return;
    const server = currentServer();
    busy = 'port25';
    error = '';
    render();
    try {
      port25Report = await apiFetch(ctx, `/servers/${server.id}/check-port25`, { method: 'POST' });
      if (destroyed) return;
      ctx.toast?.(port25Report.outbound_25_open ? 'Исходящий порт 25 открыт' : 'Исходящий порт 25 заблокирован хостером', port25Report.outbound_25_open ? 'success' : 'error');
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки порта 25';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function checkDns() {
    if (!canUseSsh || busy) return;
    const server = currentServer();
    busy = 'dns';
    error = '';
    render();
    try {
      dnsReport = await apiFetch(ctx, `/servers/${server.id}/dns-check`);
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки DNS';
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
    const payload = installed
      ? {
          mail_domain: state?.mail_domain || saved?.mail_domain,
          mail_host: state?.mail_host || saved?.mail_host,
          admin_port: state?.admin_port || saved?.admin_port || DEFAULT_ADMIN_PORT,
          webmail_enabled: state ? state.webmail_enabled : Boolean(saved?.webmail_enabled),
          webmail_port: state?.webmail_port || saved?.webmail_port || DEFAULT_WEBMAIL_PORT,
        }
      : {
          mail_domain: draft.mail_domain.trim(),
          mail_host: draft.mail_host.trim() || (draft.mail_domain.trim() ? `mail.${draft.mail_domain.trim()}` : ''),
          admin_port: Number(draft.admin_port),
          webmail_enabled: Boolean(draft.webmail_enabled),
          webmail_port: Number(draft.webmail_port),
        };
    if (!payload.mail_domain) {
      error = 'Укажите почтовый домен (например, company.com)';
      ctx.toast?.(error, 'error');
      render();
      return;
    }
    if (state?.status === 'running') {
      const confirmed = await ctx.confirm?.({
        title: 'Перезапустить Stalwart Mail?',
        message: 'Контейнеры будут пересозданы с актуальным образом. Почта, домены и настройки сохранятся.',
        confirmLabel: 'Перезапустить',
      });
      if (!confirmed) return;
    }
    busy = 'install';
    error = '';
    render();
    try {
      state = await apiFetch(ctx, `/servers/${server.id}`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (destroyed) return;
      saved = { ...state, installed: true };
      if (state.created_password) shownPassword = state.created_password;
      ctx.toast?.('Stalwart Mail готов к настройке', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка установки Stalwart Mail';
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
        ctx.toast?.('Начальный пароль не найден (проверьте docker logs dementia-stalwart)', 'error');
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
      title: 'Удалить Stalwart Mail?',
      message: 'Контейнеры Stalwart Mail / SnappyMail, почтовые данные на ноде (/opt/dementia-stalwart) и правила фаервола будут удалены безвозвратно.',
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
      state = null;
      saved = null;
      shownPassword = null;
      dnsReport = null;
      ctx.toast?.('Stalwart Mail удалён', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка удаления Stalwart Mail';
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
    lastFingerprint = serverFingerprint();
    const info = state || saved;
    const installed = isInstalled();
    const statusLabel = state ? STATUS_LABEL[state.status] : saved?.installed ? 'Статус не проверен' : 'Не установлен';
    const statusClass = state ? STATUS_CLASS[state.status] : saved?.installed ? 'bg-warn-soft text-warn' : 'bg-soft text-muted';

    const adminOpen = info?.admin_url
      ? `<a href="${esc(info.admin_url)}" target="_blank" rel="noopener noreferrer" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-админку">${icon('external', 'h-4 w-4')}</a>`
      : '';
    const webmailOpen = info?.webmail_url
      ? `<a href="${esc(info.webmail_url)}" target="_blank" rel="noopener noreferrer" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-почту">${icon('external', 'h-4 w-4')}</a>`
      : '';

    container.innerHTML = `<section class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="Stalwart Mail">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-2 min-w-0">
          ${icon('mail', 'w-4 h-4 text-brand flex-shrink-0')}
          <h3 class="font-semibold text-sm text-ink">Stalwart Mail</h3>
        </div>
        <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${statusClass}">${esc(statusLabel)}</span>
        ${installed && info?.mail_domain ? `<span class="font-mono text-xs text-muted">${esc(info.mail_domain)}</span>` : ''}
        ${ctx.readOnly || remote ? '' : `<div class="flex flex-wrap gap-2 sm:ml-auto">
          <button type="button" data-action="refresh" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('refresh', `h-3.5 w-3.5 ${busy === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          <button type="button" data-action="port25" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('globe', 'h-3.5 w-3.5')}
            Порт 25
          </button>
          ${installed && info?.mail_domain ? `<button type="button" data-action="dns" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>DNS</button>` : ''}
          <button type="button" data-action="install" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('mail', 'h-3.5 w-3.5')}
            ${esc(actionLabel(state))}
          </button>
          ${installed ? `<button type="button" data-action="remove" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>` : ''}
        </div>`}
      </div>

      ${remote ? `<p class="text-xs text-muted">Нода партнёра управляется владельцем и не имеет SSH-доступа для установки Stalwart Mail.</p>` : `
        <p class="text-xs text-muted">Корпоративная почта Stalwart (SMTP/IMAP/JMAP, zstd-сжатие и дедупликация вложений, S3 Blob Store).</p>
        ${!installed && !ctx.readOnly ? `<div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5 rounded-xl border border-line bg-paper p-3">
          <label class="space-y-1 text-xs text-muted">
            <span>Почтовый домен</span>
            <input type="text" placeholder="company.com" data-field="mail_domain" value="${esc(draft.mail_domain)}" ${busy ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <label class="space-y-1 text-xs text-muted">
            <span>Hostname почтового сервера</span>
            <input type="text" placeholder="mail.company.com" data-field="mail_host" value="${esc(draft.mail_host)}" ${busy ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <label class="space-y-1 text-xs text-muted">
            <span>Порт веб-админки</span>
            <input type="number" min="1024" max="65535" data-field="admin_port" value="${esc(draft.admin_port)}" ${busy ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
          </label>
          <div class="space-y-1 text-xs text-muted">
            <label class="inline-flex items-center gap-2 cursor-pointer text-ink">
              <input type="checkbox" data-field="webmail_enabled" ${draft.webmail_enabled ? 'checked' : ''} ${busy ? 'disabled' : ''} class="rounded border-line" />
              <span>Веб-почта SnappyMail</span>
            </label>
            <input type="number" min="1024" max="65535" data-field="webmail_port" value="${esc(draft.webmail_port)}" ${busy || !draft.webmail_enabled ? 'disabled' : ''} class="w-full rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand disabled:opacity-40" />
          </div>
        </div>` : ''}
        ${renderPort25Banner(port25Report)}
        ${renderDnsReport(dnsReport)}
        ${installed && info ? `<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
          ${renderField('Веб-админка Stalwart', info.admin_url, adminOpen)}
          ${info.webmail_url ? renderField('Веб-почта SnappyMail', info.webmail_url, webmailOpen) : renderField('IMAP / SMTP', `${info.mail_host || server.host}:993 / 465`)}
          ${!ctx.readOnly ? `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2 sm:col-span-2">
            <div class="text-xs text-faint">Вход в веб-админку (начальный пароль)</div>
            <div class="mt-1 flex min-w-0 items-center gap-2">
              <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">admin / ${shownPassword ? esc(shownPassword) : (info.has_password ? '••••••••••••••••' : 'см. docker logs dementia-stalwart')}</code>
              ${info.has_password ? `<button type="button" data-action="reveal" class="grid min-h-10 min-w-10 flex-shrink-0 place-items-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPassword ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
              ${shownPassword ? copyButton('Пароль Stalwart', shownPassword) : ''}
            </div>
          </div>` : ''}
        </div>
        ${renderDnsTable(info.dns_records, copyButton)}` : ''}
        ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
        ${busy ? `<p role="status" class="text-xs text-muted">${busy === 'refresh' ? 'Проверка Stalwart Mail по SSH…' : busy === 'install' ? 'Установка Stalwart Mail…' : busy === 'port25' ? 'Проверка исходящего порта 25…' : busy === 'dns' ? 'Проверка DNS-записей…' : 'Удаление Stalwart Mail…'}</p>` : ''}
      `}
    </section>`;

    container.querySelectorAll('[data-field]').forEach((input) => {
      const handler = () => {
        const field = input.getAttribute('data-field');
        if (input.type === 'checkbox') {
          draft[field] = input.checked;
          render();
        } else {
          draft[field] = input.value;
        }
      };
      input.addEventListener(input.type === 'checkbox' ? 'change' : 'input', handler);
    });
    container.querySelector('[data-action="refresh"]')?.addEventListener('click', () => void refresh(false));
    container.querySelector('[data-action="port25"]')?.addEventListener('click', () => void checkPort25());
    container.querySelector('[data-action="dns"]')?.addEventListener('click', () => void checkDns());
    container.querySelector('[data-action="install"]')?.addEventListener('click', () => void install());
    container.querySelector('[data-action="reveal"]')?.addEventListener('click', () => void revealPassword());
    container.querySelector('[data-action="remove"]')?.addEventListener('click', () => void remove());
    container.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const item = copyItems.get(btn.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
  }

  render();
  void loadSaved();
  if (canUseSsh) void refresh(true);
  const timer = setInterval(() => {
    if (!destroyed && serverFingerprint() !== lastFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}
