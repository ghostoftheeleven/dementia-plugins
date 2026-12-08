// Port Lookup — справочник портов (cyberhunter.fr, CC BY 4.0).
import { esc, el, api, download, copyButton, toast } from '/static/app.js';

const RISK_BADGE = { critical: 'bad', high: 'bad', medium: 'warn', low: 'ok', info: '' };

export async function render(page, params = {}) {
  const state = { q: params.prefill || '', protocol: '', category: '', range: '', risk: '', sort: 'port', offset: 0, limit: 50, total: 0 };

  page.appendChild(el(`<div class="card">
    <h2>Справочник портов</h2>
    <p class="sub">Датасет <a href="https://cyberhunter.fr" target="_blank" rel="noopener">cyberhunter.fr</a> (лицензия CC BY 4.0): 6119 портов с сервисами, категориями, оценкой риска и рекомендациями по харденингу.</p>
    <div class="row" style="align-items:flex-end">
      <div class="grow">
        <label class="lbl">Поиск (номер, сервис, название)</label>
        <input type="text" id="q" placeholder="443, rdp, smb, mysql…" value="${esc(state.q)}">
      </div>
      <div><label class="lbl">Протокол</label><select id="protocol" style="width:110px"><option value="">любой</option><option>tcp</option><option>udp</option><option>sctp</option></select></div>
      <div><label class="lbl">Категория</label><select id="category" style="width:150px">
        <option value="">все</option>
        <option value="web">web</option><option value="remote-access">remote-access</option><option value="databases">databases</option>
        <option value="email">email</option><option value="file-transfer">file-transfer</option><option value="messaging">messaging</option>
        <option value="vpn-tunnels">vpn-tunnels</option><option value="network-services">network-services</option><option value="devops">devops</option>
        <option value="monitoring">monitoring</option><option value="directory-auth">directory-auth</option><option value="gaming">gaming</option>
        <option value="iot-ics">iot-ics</option><option value="media">media</option><option value="voice-chat">voice-chat</option><option value="other">other</option>
      </select></div>
      <div><label class="lbl">Диапазон</label><select id="range" style="width:130px"><option value="">все</option><option value="well-known">0–1023</option><option value="registered">1024–49151</option><option value="dynamic">49152+</option></select></div>
      <div><label class="lbl">Риск</label><select id="risk" style="width:110px"><option value="">любой</option><option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option><option value="info">info</option></select></div>
      <div><label class="lbl">Сортировка</label><select id="sort" style="width:120px"><option value="port">по порту</option><option value="risk">по риску</option><option value="name">по имени</option></select></div>
    </div>
    <div class="row" style="margin-top:10px">
      <button type="button" class="sec sm" id="export-csv">Экспорт CSV</button>
      <button type="button" class="sec sm" id="export-json">Экспорт JSON</button>
      <span class="sub" id="total-label" style="margin-left:auto"></span>
    </div>
  </div>`));
  const tableBox = el('<div class="card" style="padding:8px 12px"></div>');
  const detailBox = el('<div></div>');
  page.appendChild(tableBox);
  page.appendChild(detailBox);

  function queryString(withFormat) {
    const p = new URLSearchParams();
    if (state.q) p.set('q', state.q);
    if (state.protocol) p.set('protocol', state.protocol);
    if (state.category) p.set('category', state.category);
    if (state.range) p.set('range', state.range);
    if (state.risk) p.set('risk', state.risk);
    if (withFormat) { p.set('format', withFormat); return p.toString(); }
    p.set('sort', state.sort);
    p.set('limit', state.limit);
    p.set('offset', state.offset);
    return p.toString();
  }

  let debounceTimer = null;
  async function search() {
    tableBox.innerHTML = '<div class="empty-note"><span class="spinner"></span>Загрузка…</div>';
    try {
      const data = await api(`/api/ports?${queryString()}`);
      state.total = data.total;
      renderTable(data);
    } catch (err) {
      tableBox.innerHTML = `<div class="empty-note" style="color:var(--bad)">${esc(err.message)}</div>`;
    }
  }

  function renderTable(data) {
    document.querySelector('#total-label').textContent = `Найдено: ${data.total}`;
    if (!data.results.length) {
      tableBox.innerHTML = '<div class="empty-note">Ничего не найдено — измените фильтры.</div>';
      return;
    }
    const rows = data.results.map((p) => `<tr class="clickable" data-port="${p.port}">
      <td class="mono" style="font-weight:600">${p.port}${p.end ? '–' + p.end : ''}</td>
      <td>${esc(p.name)}</td>
      <td class="mono">${esc(p.services.slice(0, 3).join(', '))}</td>
      <td class="mono">${esc(p.protocols.join('/') || '—')}</td>
      <td><span class="badge">${esc(p.category)}</span></td>
      <td><span class="badge ${RISK_BADGE[(p.risk || {}).level] || ''}">${esc((p.risk || {}).level || '—')}</span></td>
    </tr>`).join('');
    tableBox.innerHTML = `<table class="tbl"><thead><tr><th>Порт</th><th>Название</th><th>Сервисы</th><th>Протоколы</th><th>Категория</th><th>Риск</th></tr></thead><tbody>${rows}</tbody></table>`;

    // Пагинация
    const pages = Math.ceil(data.total / state.limit);
    if (pages > 1) {
      const cur = Math.floor(state.offset / state.limit) + 1;
      const nav = el(`<div class="row" style="justify-content:center;margin-top:10px">
        <button type="button" class="ghost sm" id="prev" ${cur <= 1 ? 'disabled' : ''}>← Назад</button>
        <span class="sub mono">${cur} / ${pages}</span>
        <button type="button" class="ghost sm" id="next" ${cur >= pages ? 'disabled' : ''}>Вперёд →</button>
      </div>`);
      tableBox.appendChild(nav);
      nav.querySelector('#prev').onclick = () => { state.offset = Math.max(0, state.offset - state.limit); search(); };
      nav.querySelector('#next').onclick = () => { state.offset = state.offset + state.limit; search(); };
    }

    tableBox.querySelectorAll('tr.clickable').forEach((row) => {
      row.onclick = () => showDetail(+row.dataset.port);
    });
  }

  async function showDetail(port) {
    detailBox.innerHTML = '<div class="card"><span class="spinner"></span>Загрузка карточки…</div>';
    try {
      const p = await api(`/api/ports/${port}`);
      const card = el(`<div class="card">
        <div class="row" style="justify-content:space-between">
          <h2 style="margin:0" class="mono">Порт ${p.port}${p.end ? '–' + p.end : ''} — ${esc(p.name)}</h2>
          <button type="button" class="ghost sm" id="close-detail">Закрыть</button>
        </div>
        <div class="chip-row">
          <span class="badge ${RISK_BADGE[(p.risk || {}).level] || ''}">риск: ${esc((p.risk || {}).level || '—')} (${(p.risk || {}).score ?? '—'}/5)</span>
          <span class="badge">${esc(p.category)}</span>
          <span class="badge">${esc(p.range)}</span>
          ${p.encrypted === 'yes' ? '<span class="badge ok">шифрованный</span>' : p.encrypted === 'no' ? '<span class="badge warn">без шифрования</span>' : ''}
          ${p.official ? '<span class="badge info">официальный IANA</span>' : ''}
        </div>
        <p class="sub" style="color:var(--ink)">${esc(p.summary || '—')}</p>
        <table class="tbl"><tbody>
          <tr><th style="width:150px">Сервисы</th><td class="mono">${esc(p.services.join(', ') || '—')}</td></tr>
          <tr><th>Протоколы</th><td class="mono">${esc(p.protocols.join(', ') || '—')}</td></tr>
        </tbody></table>
        <h3>Харденинг</h3>
        <p class="sub" style="color:var(--ink)">${esc(p.hardening || '—')}</p>
        <div class="row"><span class="sub">Датасет: cyberhunter.fr, CC BY 4.0</span></div>
      </div>`);
      card.querySelector('.row:last-child').appendChild(copyButton(`Порт ${p.port}/${p.protocols[0] || 'tcp'} — ${p.name}: ${p.summary}`, 'Сводка скопирована'));
      detailBox.innerHTML = '';
      detailBox.appendChild(card);
      card.querySelector('#close-detail').onclick = () => { detailBox.innerHTML = ''; };
      card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (err) {
      detailBox.innerHTML = `<div class="card" style="color:var(--bad)">${esc(err.message)}</div>`;
    }
  }

  // События
  page.querySelector('#q').oninput = (e) => {
    state.q = e.target.value;
    state.offset = 0;
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(search, 350);
  };
  for (const id of ['protocol', 'category', 'range', 'risk', 'sort']) {
    page.querySelector('#' + id).onchange = (e) => { state[id] = e.target.value; state.offset = 0; search(); };
  }
  page.querySelector('#export-csv').onclick = () => { window.open(`/api/ports?${queryString('csv')}`, '_blank'); };
  page.querySelector('#export-json').onclick = async () => {
    try {
      const data = await api(`/api/ports?${queryString('json')}`);
      download('midnight-ports.json', JSON.stringify(data, null, 2));
    } catch (err) {
      toast('Не удалось выгрузить JSON: ' + err.message, 'err');
    }
  };

  search();
  if (params.autorun && params.prefill && /^\d+$/.test(params.prefill)) {
    showDetail(+params.prefill);
  }
}
