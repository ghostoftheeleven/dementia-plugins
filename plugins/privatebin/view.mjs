const pluginId = 'privatebin', name = 'PrivateBin', defaultPort = 8088;

function view({list, server, items, item, readOnly, manage, operationsHtml}) {
  const available = item && item.status !== 'not_installed';
  return `<header class="flex flex-wrap items-center justify-between gap-3">
    <h3 class="text-lg text-ink font-semibold">Обмен записями</h3>
    <div class="flex flex-wrap gap-2 items-center min-w-0">
      <select aria-label="Сервер PrivateBin" data-picker data-guest-ok class="min-h-10 min-w-0 max-w-full text-sm">
        ${list.map(s => `<option value="${s.id}" ${s.id === server.id ? 'selected' : ''}>${esc(s.name)} — ${statusLabels[items.get(s.id)?.status] || 'Нет данных'}</option>`).join('')}
      </select>
      <button type="button" class="${muted}" data-op="reload" data-guest-ok>Обновить</button>
    </div>
  </header>
  <div class="bg-card border border-line rounded-xl p-4 space-y-4">
    <div class="flex flex-wrap gap-2 items-center justify-between">
      <div class="min-w-0"><h4 class="text-base text-ink font-semibold break-all">${esc(server.name)}</h4>${status(item)}</div>
      ${available && !readOnly ? `<button class="${secondary}" type="button" data-op="${manage ? 'select' : 'manage'}" data-id="${server.id}">${manage ? 'К подключению' : 'Управление'}</button>` : ''}
    </div>
    ${available && !manage ? `
      ${endpoint(server,item,'Открыть PrivateBin')}
      <p class="text-sm text-warn">Прямой адрес использует HTTP. Для передачи паролей откройте сервис через свой HTTPS-прокси или VPN.</p>
      <div class="border-t border-line pt-4 space-y-2">
        <h4 class="font-medium text-sm text-ink">Одноразовая запись</h4>
        <p class="text-sm text-muted">В PrivateBin вставьте текст, выберите срок хранения и включите удаление после прочтения. Отправьте получателю ссылку на запись целиком.</p>
      </div>` : ''}
    ${!available && item ? `<p class="text-sm text-muted">После установки на ${esc(server.host)} можно будет создавать зашифрованные записи в браузере.</p>` : ''}
    ${operationsHtml}
  </div>`;
}
