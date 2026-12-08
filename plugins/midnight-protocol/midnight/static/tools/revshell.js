// Reverse Shell — генератор шаблонов для авторизованного тестирования.
import { esc, el, copyButton, download } from '/static/app.js';

const TYPE_MAP = { reverse: 'Outbound', bind: 'Bind', msf: 'MSF', hoax: 'Hoax', extra: 'Extra' };
const OS_FILTERS = ['any', 'linux', 'windows', 'macos', 'android'];
const SHELLS = ['/bin/sh', '/bin/bash', 'bash', 'sh', 'cmd.exe', 'powershell', '/system/bin/sh', 'zsh'];

export async function render(page) {
  page.appendChild(el(`<div class="card" style="border-color:var(--warn)">
    <h2 style="color:var(--warn)">⚠ Только для авторизованного тестирования</h2>
    <p class="sub" style="margin:0">Генератор шаблонов reverse/bind shell предназначен для легального пентеста и лабораторий с письменного согласия владельца инфраструктуры. Генерация происходит локально в браузере.</p>
  </div>`));

  page.appendChild(el(`<div class="card">
    <div class="row" style="align-items:flex-end">
      <div><label class="lbl">IP / хост листенера</label><input type="text" id="lhost" value="10.10.10.10" style="width:150px"></div>
      <div><label class="lbl">Порт</label>
        <div class="row" style="flex-wrap:nowrap;gap:4px">
          <input type="number" id="lport" value="4444" style="width:90px">
          <button type="button" class="ghost sm" id="port-inc" title="Порт +1">+1</button>
        </div>
      </div>
      <div><label class="lbl">Shell</label><select id="shell" style="width:130px">${SHELLS.map((s) => `<option>${s}</option>`).join('')}</select></div>
      <div><label class="lbl">Кодировка вывода</label><select id="encoding" style="width:110px"><option value="raw">Raw</option><option value="base64">Base64</option><option value="uri">URI</option><option value="hex">Hex</option></select></div>
    </div>
    <div class="row" style="margin-top:12px;align-items:flex-end">
      <div class="grow"><label class="lbl">Поиск шаблона</label><input type="text" id="search" placeholder="bash, python, ncat…"></div>
      <div><label class="lbl">Категория</label><select id="ftype" style="width:120px"><option value="">All</option><option value="reverse">Outbound</option><option value="bind">Bind</option><option value="msf">MSF</option><option value="hoax">Hoax</option><option value="extra">Extra</option></select></div>
      <div><label class="lbl">ОС</label><select id="fos" style="width:110px"><option value="any">Any</option>${OS_FILTERS.slice(1).map((o) => `<option value="${o}">${o}</option>`).join('')}</select></div>
    </div>
    <div class="row" style="margin-top:12px;align-items:flex-end">
      <div class="grow"><label class="lbl">Пресет листенера</label><select id="listener"></select></div>
      <span id="listener-copy"></span>
    </div>
    <pre class="dump mono" id="listener-cmd" style="margin-top:8px"></pre>
    <div id="status" class="empty-note">Загрузка каталога…</div>
  </div>`));

  const listBox = el('<div></div>');
  page.appendChild(listBox);

  let templates = [], listeners = [];
  try {
    const resp = await fetch('/api/data/revshells');
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Ошибка загрузки');
    templates = data.templates;
    listeners = data.listeners;
    page.querySelector('#status').textContent = `${templates.length} шаблонов · ${listeners.length} листенеров`;
  } catch (err) {
    page.querySelector('#status').innerHTML = `<span style="color:var(--bad)">Не удалось загрузить каталог: ${esc(err.message)}</span>`;
    return;
  }

  const listenerSel = page.querySelector('#listener');
  for (const l of listeners) {
    listenerSel.appendChild(el(`<option value="${esc(l.id)}">${esc(l.name)}</option>`));
  }
  const listenerCmdEl = page.querySelector('#listener-cmd');
  const listenerCopyBox = page.querySelector('#listener-copy');

  function substitute(text) {
    const lhost = page.querySelector('#lhost').value.trim() || '10.10.10.10';
    const lport = page.querySelector('#lport').value || '4444';
    const shell = page.querySelector('#shell').value;
    return text
      .replaceAll('{LHOST}', lhost)
      .replaceAll('{LPORT}', lport)
      .replaceAll('{RHOST}', lhost)
      .replaceAll('{RPORT}', lport)
      .replaceAll('{SHELL}', shell);
  }

  function encodePayload(raw) {
    const mode = page.querySelector('#encoding').value;
    if (mode === 'base64') return btoa(unescape(encodeURIComponent(raw)));
    if (mode === 'uri') return encodeURIComponent(raw);
    if (mode === 'hex') return Array.from(new TextEncoder().encode(raw), (b) => b.toString(16).padStart(2, '0')).join('');
    return raw;
  }

  function renderListener() {
    const l = listeners.find((x) => x.id === listenerSel.value) || listeners[0];
    const cmd = substitute(l.command);
    listenerCmdEl.textContent = cmd;
    listenerCopyBox.innerHTML = '';
    listenerCopyBox.appendChild(copyButton(cmd, 'Команда листенера скопирована'));
  }
  listenerSel.onchange = renderListener;
  renderListener();

  function matchesFilters(t) {
    const ftype = page.querySelector('#ftype').value;
    const fos = page.querySelector('#fos').value;
    const search = page.querySelector('#search').value.trim().toLowerCase();
    if (ftype && t.type !== ftype) return false;
    if (fos !== 'any' && !t.platform.includes(fos)) return false;
    if (search && !t.name.toLowerCase().includes(search) && !t.language.toLowerCase().includes(search) && !t.payload.toLowerCase().includes(search)) return false;
    return true;
  }

  function renderList() {
    listBox.innerHTML = '';
    const filtered = templates.filter(matchesFilters);
    if (!filtered.length) {
      listBox.appendChild(el('<div class="card empty-note">Ничего не найдено — измените фильтры.</div>'));
      return;
    }
    for (const t of filtered) {
      const payload = substitute(t.payload);
      const encoded = encodePayload(payload);
      const card = el(`<div class="card" style="margin-bottom:10px">
        <div class="row" style="justify-content:space-between">
          <h2 style="margin:0;font-size:13.5px">${esc(t.name)}</h2>
          <span class="row" style="gap:5px">
            <span class="badge violet">${esc(TYPE_MAP[t.type] || t.type)}</span>
            ${t.platform.map((p) => `<span class="badge">${esc(p)}</span>`).join('')}
            <span class="badge info">${esc(t.language)}</span>
          </span>
        </div>
        <pre class="dump mono" style="margin:8px 0 4px">${esc(encoded)}</pre>
        <div class="sub" style="font-size:11.5px">${esc(t.notes || '')}</div>
        <div class="row" style="margin-top:8px"><span class="actions"></span></div>
      </div>`);
      const actions = card.querySelector('.actions');
      actions.appendChild(copyButton(encoded, 'Payload скопирован'));
      const dlBtn = el('<button type="button" class="ghost sm">Скачать .txt</button>');
      dlBtn.onclick = () => download(`revshell-${t.id}.txt`, encoded + '\n', 'text/plain');
      actions.appendChild(dlBtn);
      listBox.appendChild(card);
    }
  }

  for (const id of ['lhost', 'lport', 'shell', 'encoding', 'search']) {
    page.querySelector('#' + id).oninput = () => { renderListener(); renderList(); };
  }
  for (const id of ['ftype', 'fos']) {
    page.querySelector('#' + id).onchange = renderList;
  }
  page.querySelector('#port-inc').onclick = () => {
    const input = page.querySelector('#lport');
    input.value = String(Math.min(65535, (+input.value || 0) + 1));
    renderListener();
    renderList();
  };
  renderList();
}
