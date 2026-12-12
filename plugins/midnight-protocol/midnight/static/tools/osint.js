// OSINT Hub — проверка IP/доменов/URL/хэшей: DNS, RDAP, TLS, VirusTotal, pivot-ссылки.
import { esc, el, apiPost, detectIndicator } from '/static/app.js';

const TYPE_BADGE = { ipv4: 'info', ipv6: 'info', domain: 'violet', url: 'violet', md5: 'warn', sha1: 'warn', sha256: 'warn' };
const PIVOT_GROUPS = {
  'Репутация': ['virustotal', 'abuseipdb', 'greynoise', 'otx'],
  'WHOIS / DNS': ['whois', 'censys'],
  'Сканеры': ['shodan', 'censys'],
  'Малварь / фишинг': ['urlhaus', 'malwarebazaar', 'phishtank', 'hybrid_analysis'],
};

export async function render(page, params = {}) {
  page.appendChild(el(`<div class="card">
    <h2>OSINT Lookup</h2>
    <p class="sub">Вставьте IP, домен, URL или хэш файла (MD5/SHA-1/SHA-256). Выполняются публичные DNS/RDAP-запросы и проверка TLS/редиректов; приватные адреса блокируются и никуда не отправляются. Ничего не сохраняется (кэш в памяти на 30 минут).</p>
    <div class="row" style="align-items:flex-end">
      <div class="grow">
        <label class="lbl">Индикатор <span id="type-hint"></span></label>
        <input type="text" id="indicator" placeholder="8.8.8.8, example.com, https://…, sha256…" value="${esc(params.prefill || '')}">
      </div>
      <button type="button" id="go">Проверить</button>
    </div>
    <div id="scan-status" class="empty-note"></div>
  </div>`));
  const resultBox = el('<div></div>');
  page.appendChild(resultBox);

  const input = page.querySelector('#indicator');
  const hint = page.querySelector('#type-hint');
  input.oninput = () => {
    const detected = detectIndicator(input.value);
    hint.innerHTML = detected ? `<span class="badge info" style="margin-left:6px">${detected.label}</span>` : '';
  };
  input.oninput();

  const status = page.querySelector('#scan-status');
  const run = async () => {
    const indicator = input.value.trim();
    if (!indicator) return;
    status.innerHTML = '<span class="spinner"></span>Выполняются внешние запросы…';
    resultBox.innerHTML = '';
    try {
      const data = await apiPost('/api/osint/lookup', { indicator });
      status.innerHTML = '';
      renderReport(data);
    } catch (err) {
      status.innerHTML = `<span style="color:var(--bad)">${esc(err.message)}</span>`;
    }
  };
  page.querySelector('#go').onclick = run;
  input.onkeydown = (e) => { if (e.key === 'Enter') run(); };
  if (params.autorun && params.prefill) { input.oninput(); run(); }

  function renderReport(r) {
    resultBox.innerHTML = '';
    const vt = r.virustotal || {};
    let vtHtml;
    if (!vt.configured) {
      vtHtml = '<span class="badge">VirusTotal: ключ не настроен</span>';
    } else if (vt.not_found) {
      vtHtml = '<span class="badge">VirusTotal: нет данных в базе</span>';
    } else if (vt.error) {
      vtHtml = `<span class="badge warn">VirusTotal: ${esc(vt.error)}</span>`;
    } else {
      const mal = vt.malicious || 0;
      vtHtml = `<span class="badge ${mal > 0 ? 'bad' : 'ok'}">VirusTotal: ${mal} вредоносных / ${vt.suspicious || 0} подозрительных</span>`;
    }

    resultBox.appendChild(el(`<div class="card">
      <div class="row" style="flex-wrap:wrap">
        <h2 style="margin:0" class="mono grow">${esc(r.indicator)}</h2>
        <span class="badge ${TYPE_BADGE[r.type] || ''}">${esc(r.type)}</span>
        ${vtHtml}
        <span class="badge">${r.duration_ms} мс</span>
      </div>
      ${(r.warnings || []).map((w) => `<div class="sub" style="color:var(--warn);margin-top:6px">${esc(w)}</div>`).join('')}
    </div>`));

    const grid = el('<div class="grid cols-2"></div>');

    // DNS
    if (Object.keys(r.dns).length) {
      const rows = Object.entries(r.dns).map(([rtype, values]) => {
        const list = Array.isArray(values) ? values : [values];
        return `<tr><th class="mono" style="width:70px">${esc(rtype.toUpperCase())}</th><td class="mono">${list.map(esc).join('<br>')}</td></tr>`;
      }).join('');
      grid.appendChild(el(`<div class="card"><h2>DNS</h2><table class="tbl"><tbody>${rows}</tbody></table></div>`));
    }

    // RDAP
    if (r.rdap) {
      const net = r.rdap.network || {};
      const age = r.rdap.age_days;
      grid.appendChild(el(`<div class="card"><h2>RDAP / WHOIS</h2>
        <table class="tbl"><tbody>
          ${r.rdap.registrar ? `<tr><th style="width:130px">Регистратор</th><td>${esc(r.rdap.registrar)}</td></tr>` : ''}
          ${r.rdap.created ? `<tr><th>Создан</th><td class="mono">${esc(r.rdap.created.slice(0, 10))}${age != null ? ` <span class="badge ${age < 90 ? 'warn' : ''}">${age} дн. назад</span>` : ''}</td></tr>` : ''}
          ${r.rdap.expires ? `<tr><th>Истекает</th><td class="mono">${esc(r.rdap.expires.slice(0, 10))}</td></tr>` : ''}
          ${net.name ? `<tr><th>Сеть</th><td class="mono">${esc(net.name)} (${esc(net.start || '')} – ${esc(net.end || '')})</td></tr>` : ''}
          ${net.handle ? `<tr><th>Handle</th><td class="mono">${esc(net.handle)}</td></tr>` : ''}
          ${net.country ? `<tr><th>Страна</th><td class="mono">${esc(net.country)}</td></tr>` : ''}
        </tbody></table>
        ${age != null && age < 90 ? '<p class="sub" style="color:var(--warn);margin-bottom:0">Свежий домен (младше 90 дней) — типичный признак фишинговой инфраструктуры.</p>' : ''}
      </div>`));
    }

    // TLS + редиректы
    if (r.tls || (r.redirect_chain || []).length) {
      const chain = (r.redirect_chain || []).filter(Boolean);
      grid.appendChild(el(`<div class="card"><h2>HTTP / TLS</h2>
        ${r.http_status ? `<div class="sub">HTTP-статус: <span class="mono">${r.http_status}</span></div>` : ''}
        ${chain.length ? `<div class="sub" style="margin-top:4px">Цепочка редиректов:</div><pre class="dump">${esc(chain.join('\n→ '))}</pre>` : ''}
        ${r.tls ? `<table class="tbl"><tbody>
          <tr><th style="width:130px">Субъект</th><td class="mono">${esc(r.tls.subject || '—')}</td></tr>
          <tr><th>Издатель</th><td class="mono">${esc(r.tls.issuer || '—')}</td></tr>
          <tr><th>Истекает</th><td class="mono">${esc(r.tls.not_after || '—')}${r.tls.days_until_expiry != null ? ` (${r.tls.days_until_expiry} дн.)` : ''}</td></tr>
        </tbody></table>` : ''}
      </div>`));
    }
    resultBox.appendChild(grid);

    // Pivot-ссылки
    if (Object.keys(r.pivot_links).length) {
      const card = el('<div class="card"><h2>Pivot-ссылки</h2></div>');
      for (const [group, keys] of Object.entries(PIVOT_GROUPS)) {
        const links = keys.filter((k) => r.pivot_links[k]);
        if (!links.length) continue;
        card.appendChild(el(`<div style="margin-bottom:8px"><div class="lbl" style="margin-bottom:5px">${esc(group)}</div><div class="chip-row" style="margin:0">
          ${links.map((k) => `<a class="badge info" href="${esc(r.pivot_links[k])}" target="_blank" rel="noopener noreferrer">${esc(k)}</a>`).join('')}
        </div></div>`));
      }
      resultBox.appendChild(card);
    }
  }
}
