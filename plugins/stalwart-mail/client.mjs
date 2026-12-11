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
  rotate: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/></svg>',
  pencil: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/></svg>',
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
    <div class="mt-2 space-y-2">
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
  const credDrafts = new Map();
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

  async function restartContainer(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'restart');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/restart`, { method: 'POST' });
      if (destroyed) return;
      statuses.set(server.id, value);
      overview.set(server.id, { ...value, installed: value.status !== 'not_installed' });
      ctx.toast?.(`Stalwart Mail перезапущен на «${server.name}»`, 'success');
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка перезапуска Stalwart Mail';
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

    if (installed) {
      const confirmed = await ctx.confirm?.({
        title: 'Обновить образ Stalwart Mail?',
        message: 'Будет скачан свежий образ Stalwart Mail и пересоздан контейнер. Почта, домены, ящики и настройки сохранятся.',
        confirmLabel: 'Обновить образ',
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
        ctx.toast?.('Пароль не сохранён — нажмите «Изменить», чтобы записать актуальные данные входа', 'error');
        return;
      }
      passwords.set(server.id, data.password);
      render();
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Не удалось получить пароль', 'error');
    }
  }

  async function saveCredentials(server) {
    const draft = credDrafts.get(server.id);
    if (!draft) return;
    const adminUser = draft.admin_user.trim();
    const password = draft.password;
    if (!adminUser || !password) {
      ctx.toast?.('Укажите логин и пароль администратора', 'error');
      return;
    }
    busy.set(server.id, 'creds');
    render();
    try {
      const res = await apiFetch(ctx, `/servers/${server.id}/credentials`, {
        method: 'PUT',
        body: JSON.stringify({ admin_user: adminUser, password }),
      });
      if (destroyed) return;
      const curState = statuses.get(server.id);
      if (curState) statuses.set(server.id, { ...curState, admin_user: res.admin_user, has_password: true });
      const curOverview = overview.get(server.id);
      if (curOverview) overview.set(server.id, { ...curOverview, admin_user: res.admin_user, has_password: true });
      passwords.set(server.id, password);
      credDrafts.delete(server.id);
      ctx.toast?.('Учётные данные админки сохранены в панели (зашифрованы)', 'success');
    } catch (err) {
      if (!destroyed) ctx.toast?.(err instanceof Error ? err.message : 'Не удалось сохранить учётные данные', 'error');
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
      credDrafts.delete(server.id);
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

  const mailboxes = new Map();
  const mboxVisible = new Set();
  const mboxBusy = new Set();
  const mboxErrors = new Map();
  const mboxDrafts = new Map();

  function mboxDraft(sid) {
    if (!mboxDrafts.has(sid)) mboxDrafts.set(sid, { name: '', password: '', quota_mb: '', description: '' });
    return mboxDrafts.get(sid);
  }

  function fmtSize(bytes) {
    if (!bytes) return '0 МБ';
    if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(1)} ГБ`;
    return `${Math.max(1, Math.round(bytes / 1048576))} МБ`;
  }

  async function loadMailboxes(server) {
    const sid = Number(server.id);
    mboxBusy.add(sid + ':load');
    mboxErrors.delete(sid);
    render();
    try {
      const data = await apiFetch(ctx, `/servers/${sid}/mailboxes`);
      mailboxes.set(sid, data.mailboxes || []);
    } catch (err) {
      mboxErrors.set(sid, err instanceof Error ? err.message : 'Не удалось загрузить ящики');
    } finally {
      mboxBusy.delete(sid + ':load');
      if (!destroyed) render();
    }
  }

  async function createMailbox(server) {
    const sid = Number(server.id);
    const draft = mboxDraft(sid);
    if (!draft.name.trim()) { mboxErrors.set(sid, 'Укажите логин ящика'); render(); return; }
    if ((draft.password || '').length < 8) { mboxErrors.set(sid, 'Пароль — минимум 8 символов'); render(); return; }
    mboxBusy.add(sid + ':add');
    mboxErrors.delete(sid);
    render();
    try {
      const res = await apiFetch(ctx, `/servers/${sid}/mailboxes`, {
        method: 'POST',
        body: JSON.stringify({ name: draft.name.trim(), password: draft.password, quota_mb: draft.quota_mb ? Number(draft.quota_mb) : undefined, description: draft.description || undefined }),
      });
      ctx.toast?.(`Ящик ${res.email} создан`);
      mboxDrafts.set(sid, { name: '', password: '', quota_mb: '', description: '' });
      await loadMailboxes(server);
    } catch (err) {
      mboxErrors.set(sid, err instanceof Error ? err.message : 'Не удалось создать ящик');
    } finally {
      mboxBusy.delete(sid + ':add');
      if (!destroyed) render();
    }
  }

  async function deleteMailbox(server, box) {
    const sid = Number(server.id);
    const ok = await ctx.confirm?.({
      title: 'Удалить ящик?',
      message: `Ящик ${box.email} будет удалён вместе со всей почтой. Действие необратимо.`,
      confirmText: 'Удалить',
      danger: true,
    });
    if (!ok) return;
    mboxBusy.add(sid + ':del:' + box.id);
    mboxErrors.delete(sid);
    render();
    try {
      await apiFetch(ctx, `/servers/${sid}/mailboxes/${encodeURIComponent(box.id)}`, { method: 'DELETE' });
      ctx.toast?.(`Ящик ${box.email} удалён`);
      await loadMailboxes(server);
    } catch (err) {
      mboxErrors.set(sid, err instanceof Error ? err.message : 'Не удалось удалить ящик');
    } finally {
      mboxBusy.delete(sid + ':del:' + box.id);
      if (!destroyed) render();
    }
  }

  function renderMboxBlock(server, info) {
    const sid = Number(server.id);
    if (!mboxVisible.has(sid)) {
      return `<div><button type="button" data-mbox-toggle="${sid}" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press">${icon('mail', 'h-3.5 w-3.5')} Почтовые ящики</button></div>`;
    }
    const boxes = mailboxes.get(sid) || null;
    const draft = mboxDraft(sid);
    const err = mboxErrors.get(sid) || '';
    const loading = mboxBusy.has(sid + ':load');
    const rows = boxes === null
      ? `<p class="text-xs text-muted">${loading ? 'Загрузка ящиков с ноды…' : 'Список не загружен.'}</p>`
      : boxes.length === 0
        ? '<p class="text-xs text-muted">Ящиков пока нет — создайте первый ниже.</p>'
        : boxes.map((box) => `<div class="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-card px-2.5 py-1.5">
            <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(box.email)}</code>
            ${box.is_admin ? '<span class="rounded-full bg-info-soft px-2 py-0.5 text-xs text-info">админ</span>' : ''}
            <span class="font-mono text-xs text-faint">${esc(fmtSize(box.used_bytes))}${box.quota_bytes ? ' / ' + esc(fmtSize(box.quota_bytes)) : ''}</span>
            ${box.is_admin || ctx.readOnly ? '' : `<button type="button" data-mbox-del="${sid}" data-box-id="${esc(box.id)}" data-box-email="${esc(box.email)}" ${mboxBusy.has(sid + ':del:' + box.id) ? 'disabled' : ''} class="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-line bg-soft text-bad btn-press disabled:opacity-50" aria-label="Удалить ящик ${esc(box.email)}">${icon('trash', 'h-3.5 w-3.5')}</button>`}
          </div>`).join('');
    const form = ctx.readOnly ? '' : `<div class="grid grid-cols-2 md:grid-cols-4 gap-2">
        <input type="text" placeholder="Логин (ivan)" data-mbox-field="name" data-server="${sid}" value="${esc(draft.name)}" class="rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <input type="password" placeholder="Пароль (мин. 8)" data-mbox-field="password" data-server="${sid}" value="${esc(draft.password)}" class="rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <input type="number" min="0" placeholder="Квота, МБ (пусто — без лимита)" data-mbox-field="quota_mb" data-server="${sid}" value="${esc(draft.quota_mb)}" class="rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
        <button type="button" data-mbox-add="${sid}" ${mboxBusy.has(sid + ':add') ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${mboxBusy.has(sid + ':add') ? 'Создание…' : 'Создать ящик'}</button>
      </div>`;
    return `<div class="rounded-lg border border-line bg-paper p-3 space-y-2">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-medium text-ink">Почтовые ящики${boxes ? ` (${boxes.length})` : ''}</span>
        <button type="button" data-mbox-refresh="${sid}" ${loading ? 'disabled' : ''} class="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink disabled:opacity-50" aria-label="Обновить список ящиков">${icon('refresh', `h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`)}</button>
        <span class="text-xs text-faint">через API Stalwart с сохранённым логином администратора</span>
      </div>
      ${rows}
      ${form}
      ${err ? `<p role="alert" class="text-xs text-bad">${esc(err)}</p>` : ''}
    </div>`;
  }

  function renderCard(server) {
    const state = statuses.get(server.id) || null;
    const saved = savedEntry(server);
    const info = state || saved;
    const installed = isInstalled(server);
    const draft = getDraft(server.id);
    const credDraft = credDrafts.get(server.id) || null;
    const presentation = statusPresentation(server);
    const action = busy.get(server.id) || null;
    const error = errors.get(server.id) || '';
    const shownPass = passwords.get(server.id) || null;
    const adminUser = info?.admin_user || 'admin';

    const adminOpen = info?.admin_url
      ? `<a href="${esc(info.admin_url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-админку">${icon('external', 'h-4 w-4')}</a>`
      : '';
    const setupOpen = info?.setup_url
      ? `<a href="${esc(info.setup_url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть мастер настройки">${icon('external', 'h-4 w-4')}</a>`
      : '';

    const setupBanner = installed && info && !info.configured
      ? `<div class="rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
          Первичная настройка не завершена. Откройте <span class="font-mono">мастер настройки</span> по адресу ниже и пройдите все шаги: в поле «Server Hostname» уже должен быть заполнен <span class="font-mono">${esc(info.mail_host || '')}</span> — не меняйте его, иначе вход в админку не заработает. После «Finish setup» нажмите «Перезапустить» в этой карточке — сервер выйдет из режима настройки и поднимет почту и HTTPS.
        </div>`
      : '';
    const readyBanner = installed && info?.configured
      ? `<div class="rounded-lg border border-line bg-ok-soft px-3 py-2 text-xs text-ok">
          Настройка завершена. Вход в админку — только по HTTPS-адресу <span class="font-mono">${esc(info.mail_host || '')}</span> (это ограничение Stalwart: по голому IP с портом вход невозможен, ошибка «Unknown client id»). Пока Let’s Encrypt не выпустил сертификат, браузер может показывать предупреждение о самоподписанном сертификате — подождите пару минут, не принимая его. Для выпуска сертификата нужны DNS-записи из подсказки ниже и открытый снаружи порт 443.
        </div>`
      : '';
    const webmailOpen = info?.webmail_url
      ? `<a href="${esc(info.webmail_url)}" target="_blank" rel="noopener noreferrer" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Открыть веб-почту">${icon('external', 'h-4 w-4')}</a>`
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
          <div class="sm:col-span-2 rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
            ${esc('Внимание: до выпуска сертификата Let’s Encrypt веб-админка Stalwart и SnappyMail доступны по открытому HTTP. Шифрование почтовых протоколов это не отменяет, но веб-сессии лучше открывать через VPN/SSH-туннель и как можно скорее завершить DNS-настройку для HTTPS.')}
          </div>
        </div>`
      : '';

    const credsBlock = installed && info && !ctx.readOnly
      ? (credDraft
          ? `<div class="rounded-lg border border-line bg-paper p-3 space-y-2 text-xs">
              <div class="font-medium text-ink">Сохранить логин и пароль админки Stalwart</div>
              <p class="text-faint">После мастера настройки Stalwart хранит пароль только в виде хэша и не выводит его в логи. Сохраните новые данные здесь (в БД панели они шифруются).</p>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <input type="text" placeholder="Логин (например, admin)" data-cred-field="admin_user" data-server="${Number(server.id)}" value="${esc(credDraft.admin_user)}" ${action ? 'disabled' : ''} class="rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
                <input type="password" placeholder="Новый пароль" data-cred-field="password" data-server="${Number(server.id)}" value="${esc(credDraft.password)}" ${action ? 'disabled' : ''} class="rounded-lg border border-line bg-card px-2.5 py-2 font-mono text-xs text-ink focus:outline-none focus:border-brand" />
              </div>
              <div class="flex items-center gap-2">
                <button type="button" data-save-creds="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">${action === 'creds' ? 'Сохранение…' : 'Сохранить'}</button>
                <button type="button" data-cancel-creds="${Number(server.id)}" class="text-xs text-muted hover:text-ink">Отмена</button>
              </div>
            </div>`
          : `<div class="min-w-0 rounded-lg border border-line bg-paper px-3 py-2">
              <div class="text-xs text-faint">Вход в веб-админку</div>
              <div class="mt-1 flex min-w-0 items-center gap-2">
                <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(adminUser)} / ${shownPass ? esc(shownPass) : (info.has_password ? '••••••••••••••••' : 'не сохранён')}</code>
                ${info.has_password ? `<button type="button" data-reveal="${Number(server.id)}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="${shownPass ? 'Скрыть пароль' : 'Показать пароль'}">${icon('eye', 'h-4 w-4')}</button>` : ''}
                ${shownPass ? copyButton('Пароль Stalwart', shownPass) : ''}
                <button type="button" data-edit-creds="${Number(server.id)}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" title="Сохранить новый логин/пароль после настройки" aria-label="Изменить сохранённые логин и пароль">${icon('pencil', 'h-4 w-4')}</button>
              </div>
            </div>`)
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
          ${installed ? `<button type="button" data-restart="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('rotate', `h-3.5 w-3.5 ${action === 'restart' ? 'animate-spin' : ''}`)}
            Перезапустить
          </button>
          <button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">
            Обновить образ
          </button>
          <button type="button" data-remove="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
            ${icon('trash', 'h-3.5 w-3.5')}
            Удалить
          </button>` : `<button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('mail', 'h-3.5 w-3.5')}
            Установить Stalwart
          </button>`}
        </div>`}
      </div>
      <p class="text-xs text-muted">Корпоративный почтовый сервер Stalwart (SMTP/IMAP/JMAP, zstd-сжатие и дедупликация вложений, подключение S3). На ноде должны быть свободны порты 25, 143, 443, 465, 587, 993 и 4190. Порядок запуска: настройте DNS-записи домена, пройдите мастер настройки по адресу из карточки, затем нажмите «Перезапустить» — после этого вход в админку работает только по HTTPS-адресу почтового hostname.</p>
      ${setupForm}
      ${renderPort25Banner(port25Reports.get(server.id))}
      ${renderDnsReport(dnsReports.get(server.id))}
      ${setupBanner}
      ${readyBanner}
      ${installed && info ? `<div class="grid grid-cols-1 gap-2">
        ${renderField('Веб-админка Stalwart (вход после настройки)', info.admin_url, adminOpen)}
        ${renderField('Мастер настройки и recovery (вход в админку здесь невозможен)', info.setup_url, setupOpen)}
        ${credsBlock}
        ${info.configured ? renderMboxBlock(server, info) : ''}
        ${info.webmail_url ? renderField('Веб-почта SnappyMail (админка: /?admin)', info.webmail_url, webmailOpen) : ''}
        ${renderField('IMAP / SMTP для клиентов', `${info.mail_host || server.host} — IMAP 993 (SSL), SMTP 465 (SSL) / 587 (STARTTLS)`)}
      </div>
      ${renderDnsTable(info.dns_records, copyButton)}` : ''}
      ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-xs text-muted">${action === 'refresh' ? 'Проверка Stalwart Mail по SSH…' : action === 'restart' ? 'Перезапуск контейнера Stalwart Mail…' : action === 'install' ? 'Установка / обновление Stalwart Mail…' : action === 'port25' ? 'Проверка исходящего порта 25…' : action === 'dns' ? 'Проверка DNS-записей…' : action === 'creds' ? 'Сохранение учётных данных…' : 'Удаление Stalwart Mail…'}</p>` : ''}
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
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">${servers.map(renderCard).join('')}</div>`;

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
    container.querySelectorAll('[data-cred-field]').forEach((input) => {
      input.addEventListener('input', () => {
        const sid = Number(input.getAttribute('data-server'));
        const field = input.getAttribute('data-cred-field');
        const draft = credDrafts.get(sid);
        if (draft) draft[field] = input.value;
      });
    });
    container.querySelectorAll('[data-edit-creds]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-edit-creds'));
        const info = statuses.get(sid) || overview.get(sid);
        credDrafts.set(sid, { admin_user: info?.admin_user || 'admin', password: '' });
        render();
      });
    });
    container.querySelectorAll('[data-save-creds]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-save-creds')));
        if (s) void saveCredentials(s);
      });
    });
    container.querySelectorAll('[data-cancel-creds]').forEach((btn) => {
      btn.addEventListener('click', () => {
        credDrafts.delete(Number(btn.getAttribute('data-cancel-creds')));
        render();
      });
    });
    container.querySelectorAll('[data-check]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-check')));
        if (s) void checkStatus(s);
      });
    });
    container.querySelectorAll('[data-restart]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-restart')));
        if (s) void restartContainer(s);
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
    container.querySelectorAll('[data-mbox-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sid = Number(btn.getAttribute('data-mbox-toggle'));
        mboxVisible.add(sid);
        const s = localServers().find((i) => i.id === sid);
        render();
        if (s && !mailboxes.has(sid)) void loadMailboxes(s);
      });
    });
    container.querySelectorAll('[data-mbox-refresh]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-mbox-refresh')));
        if (s) void loadMailboxes(s);
      });
    });
    container.querySelectorAll('[data-mbox-add]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-mbox-add')));
        if (s) void createMailbox(s);
      });
    });
    container.querySelectorAll('[data-mbox-del]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = localServers().find((i) => i.id === Number(btn.getAttribute('data-mbox-del')));
        if (s) void deleteMailbox(s, { id: btn.getAttribute('data-box-id'), email: btn.getAttribute('data-box-email') });
      });
    });
    container.querySelectorAll('[data-mbox-field]').forEach((input) => {
      input.addEventListener('input', () => {
        const draft = mboxDraft(Number(input.getAttribute('data-server')));
        draft[input.getAttribute('data-mbox-field')] = input.value;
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
