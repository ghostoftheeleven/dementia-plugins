/**
 * RustDesk Server — внешний клиентский ESM-модуль плагина для Dementia Panel Runtime v1.
 * Загружается панелью с /plugin-assets/rustdesk/client.mjs и монтируется в рабочую область плагина.
 */

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function mount(container, ctx) {
  let destroyed = false;
  const statuses = new Map();
  let busyId = null;

  const localServers = (ctx.servers || []).filter((s) => s.remote_panel_id === null);

  async function checkStatus(serverId) {
    busyId = serverId;
    render();
    try {
      const data = await ctx.apiFetch(`${ctx.apiBase}/servers/${serverId}/status`);
      if (destroyed) return;
      statuses.set(serverId, data);
    } catch (err) {
      if (!destroyed) ctx.toast(err.message || 'Ошибка проверки RustDesk', 'error');
    } finally {
      if (!destroyed) {
        busyId = null;
        render();
      }
    }
  }

  async function installOnServer(serverId, name) {
    busyId = serverId;
    render();
    try {
      const data = await ctx.apiFetch(`/api/servers/${serverId}/rustdesk`, { method: 'POST' });
      if (destroyed) return;
      statuses.set(serverId, data);
      ctx.toast(`RustDesk Server установлен на «${name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) ctx.toast(err.message || 'Ошибка установки RustDesk', 'error');
    } finally {
      if (!destroyed) {
        busyId = null;
        render();
      }
    }
  }

  async function removeFromServer(serverId, name) {
    const ok = await ctx.confirm({
      title: `Удалить RustDesk с «${name}»?`,
      message: 'Контейнеры hbbs и hbbr будут остановлены и удалены с ноды.',
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!ok || destroyed) return;
    busyId = serverId;
    render();
    try {
      await ctx.apiFetch(`${ctx.apiBase}/servers/${serverId}`, { method: 'DELETE' });
      if (destroyed) return;
      statuses.set(serverId, { status: 'not_installed', id_server: '', relay_server: '', public_key: null });
      ctx.toast(`RustDesk Server удалён с «${name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) ctx.toast(err.message || 'Ошибка удаления RustDesk', 'error');
    } finally {
      if (!destroyed) {
        busyId = null;
        render();
      }
    }
  }

  function copy(value, label) {
    navigator.clipboard?.writeText(value).then(
      () => ctx.toast(`Скопировано: ${label}`, 'success'),
      () => ctx.toast('Не удалось скопировать', 'error'),
    );
  }

  function render() {
    if (destroyed) return;
    if (localServers.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых серверов. Добавьте сервер в разделе «Серверы», чтобы установить RustDesk Server.
      </div>`;
      return;
    }

    const cards = localServers.map((s) => {
      const st = statuses.get(s.id);
      const pubKey = st?.public_key ?? s.rustdesk_public_key ?? null;
      const status = st?.status ?? (pubKey ? 'running' : 'not_installed');
      const isBusy = busyId === s.id;
      const badgeCls =
        status === 'running'
          ? 'bg-ok-soft text-ok'
          : status === 'degraded'
            ? 'bg-warn-soft text-warn'
            : 'bg-soft text-faint';
      const badgeLabel =
        status === 'running' ? 'Работает' : status === 'degraded' ? 'Сбой' : 'Не установлен';

      return `
        <div class="bg-card border border-line rounded-2xl p-4 space-y-3 text-xs">
          <div class="flex items-start justify-between gap-2">
            <div class="min-w-0">
              <div class="flex items-center gap-2 flex-wrap">
                <button type="button" data-open-server="${s.id}" data-guest-ok class="text-sm font-semibold text-ink hover:underline truncate">${esc(s.name)}</button>
                <span class="px-2 py-0.5 rounded-full text-xs ${badgeCls}">${badgeLabel}</span>
              </div>
              <div class="font-mono text-faint mt-0.5 truncate">${esc(s.host)}</div>
            </div>
            ${ctx.readOnly ? '' : `
              <div class="flex items-center gap-1.5 shrink-0">
                ${status === 'not_installed'
                  ? `<button type="button" data-install="${s.id}" ${isBusy ? 'disabled' : ''} class="bg-brand text-on-accent font-semibold px-3 py-1.5 rounded-lg btn-press disabled:opacity-50">${isBusy ? 'Установка…' : 'Установить'}</button>`
                  : `
                    <button type="button" data-check="${s.id}" ${isBusy ? 'disabled' : ''} class="bg-soft hover:bg-soft-2 border border-line text-ink px-2.5 py-1.5 rounded-lg transition disabled:opacity-50">${isBusy ? '…' : 'Проверить'}</button>
                    <button type="button" data-remove="${s.id}" ${isBusy ? 'disabled' : ''} class="bg-soft hover:bg-bad-soft border border-line text-muted hover:text-bad px-2.5 py-1.5 rounded-lg transition disabled:opacity-50">Удалить</button>
                  `}
              </div>
            `}
          </div>
          ${pubKey ? `
            <div class="space-y-1.5 pt-2 border-t border-line/70">
              <div class="flex items-center justify-between gap-2 bg-paper border border-line rounded-lg px-2.5 py-1.5">
                <div class="min-w-0 truncate"><span class="text-faint mr-2">ID-сервер:</span><span class="font-mono text-ink">${esc(s.host)}</span></div>
                <button type="button" data-copy="${esc(s.host)}" data-copy-label="ID-сервер" data-guest-ok class="text-muted hover:text-ink shrink-0">Копировать</button>
              </div>
              <div class="flex items-center justify-between gap-2 bg-paper border border-line rounded-lg px-2.5 py-1.5">
                <div class="min-w-0 truncate"><span class="text-faint mr-2">Relay:</span><span class="font-mono text-ink">${esc(s.host)}:21117</span></div>
                <button type="button" data-copy="${esc(s.host)}:21117" data-copy-label="Relay" data-guest-ok class="text-muted hover:text-ink shrink-0">Копировать</button>
              </div>
              <div class="flex items-center justify-between gap-2 bg-paper border border-line rounded-lg px-2.5 py-1.5">
                <div class="min-w-0 truncate"><span class="text-faint mr-2">Ключ:</span><span class="font-mono text-ink">${esc(pubKey)}</span></div>
                <button type="button" data-copy="${esc(pubKey)}" data-copy-label="Публичный ключ" data-guest-ok class="text-muted hover:text-ink shrink-0">Копировать</button>
              </div>
            </div>
          ` : ''}
        </div>
      `;
    }).join('');

    container.innerHTML = `<div class="grid grid-cols-1 lg:grid-cols-2 gap-4">${cards}</div>`;

    container.querySelectorAll('[data-open-server]').forEach((btn) => {
      btn.addEventListener('click', () => ctx.onOpenServer(Number(btn.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-check]').forEach((btn) => {
      btn.addEventListener('click', () => void checkStatus(Number(btn.getAttribute('data-check'))));
    });
    container.querySelectorAll('[data-install]').forEach((btn) => {
      const id = Number(btn.getAttribute('data-install'));
      const srv = localServers.find((x) => x.id === id);
      btn.addEventListener('click', () => void installOnServer(id, srv?.name || String(id)));
    });
    container.querySelectorAll('[data-remove]').forEach((btn) => {
      const id = Number(btn.getAttribute('data-remove'));
      const srv = localServers.find((x) => x.id === id);
      btn.addEventListener('click', () => void removeFromServer(id, srv?.name || String(id)));
    });
    container.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => copy(btn.getAttribute('data-copy') || '', btn.getAttribute('data-copy-label') || 'Значение'));
    });
  }

  render();
  return () => {
    destroyed = true;
  };
}
