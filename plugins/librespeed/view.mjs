const pluginId = 'librespeed', name = 'LibreSpeed', defaultPort = 8089;

function view({list, server, items, readOnly, manage, operationsHtml}) {
  const online = list.filter(s => items.get(s.id)?.status === 'running');
  return `<header class="flex flex-wrap gap-3 items-center justify-between">
    <div><h3 class="text-lg text-ink font-semibold">Точки измерения</h3>
    <p class="text-sm text-muted">Доступно ${online.length} из ${list.length}. Скорость, задержка и джиттер измеряются от вашего браузера до выбранного сервера.</p></div>
    <button type="button" class="${secondary}" data-op="reload" data-guest-ok>Обновить</button>
  </header>
  <div class="bg-card rounded-xl border border-line px-4">
    ${[...online,...list.filter(s => !online.includes(s))].map(s => {
      const row = items.get(s.id);
      const expanded = s.id === server.id && manage;
      const install = row?.status === 'not_installed';
      return `<article class="space-y-3 py-4 min-w-0 border-b border-line last:border-0">
        <div class="flex flex-wrap gap-3 items-center justify-between">
          <div class="min-w-0">
            <h4 class="text-base text-ink font-semibold break-all">${esc(s.name)}</h4>
            <div class="flex flex-wrap gap-2 items-center">${status(row)}
              ${!address(s,row) ? `<span class="font-mono text-xs text-muted break-all">${esc(s.host)}</span>` : ''}
            </div>
          </div>
          ${endpoint(s,row,'Открыть тест')}
          ${!row ? `<button type="button" class="${muted}" data-guest-ok data-op="select" data-id="${s.id}">Причина ошибки</button>` :
            readOnly ? '' : `<button type="button" class="${muted}" data-op="${expanded ? 'select' : 'manage'}" aria-expanded="${expanded}" data-id="${s.id}">${expanded ? 'Свернуть' : install ? 'Настроить' : 'Управление'}</button>`}
        </div>
        ${expanded ? operationsHtml : ''}
      </article>`;
    }).join('')}
  </div>
  <p class="text-xs text-muted">Тест расходует трафик сервера. Для закрытых точек ограничьте доступ через Caddy или VPN.</p>`;
}
