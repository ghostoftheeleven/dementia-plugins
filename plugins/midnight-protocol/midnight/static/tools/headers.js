// Security Headers — аудит HTTP-заголовков безопасности сайта.
import { esc, el, apiPost, gradeClass, copyButton } from '/static/app.js';

const STATUS_BADGE = { pass: 'ok', warn: 'warn', fail: 'bad' };
const STATUS_TEXT = { pass: 'OK', warn: 'Внимание', fail: 'Проблема' };

export async function render(page, params = {}) {
  page.appendChild(el(`<div class="card">
    <h2>Сканер заголовков безопасности</h2>
    <p class="sub">Проверка CSP, HSTS, X-Frame-Options, cookies, TLS-сертификата и утечек версий. Запрос выполняется с сервера панели (User-Agent <span class="mono">MidnightProtocol-HttpProbe/2.0</span>), тело страницы не загружается, внутренние адреса блокируются SSRF-защитой.</p>
    <div class="row" style="align-items:flex-end">
      <div class="grow">
        <label class="lbl">URL или домен</label>
        <input type="text" id="url" placeholder="https://example.com" value="${esc(params.prefill || '')}">
      </div>
      <button type="button" id="go">Сканировать</button>
    </div>
    <div id="scan-status" class="empty-note"></div>
  </div>`));
  const resultBox = el('<div></div>');
  page.appendChild(resultBox);

  const status = page.querySelector('#scan-status');
  const run = async () => {
    const url = page.querySelector('#url').value.trim();
    if (!url) return;
    status.innerHTML = '<span class="spinner"></span>Запрос заголовков…';
    resultBox.innerHTML = '';
    try {
      const data = await apiPost('/api/headers/scan', { url });
      status.innerHTML = '';
      renderReport(data);
    } catch (err) {
      status.innerHTML = `<span style="color:var(--bad)">${esc(err.message)}</span>`;
    }
  };
  page.querySelector('#go').onclick = run;
  page.querySelector('#url').onkeydown = (e) => { if (e.key === 'Enter') run(); };
  if (params.autorun && params.prefill) run();

  function renderReport(r) {
    resultBox.innerHTML = '';
    const head = el(`<div class="card">
      <div class="row" style="flex-wrap:wrap">
        <span class="grade ${gradeClass(r.grade)}">${esc(r.grade)}</span>
        <div class="grow">
          <h2 style="margin:0" class="mono">${esc(r.final_url)}</h2>
          <div class="sub" style="margin:2px 0 0">HTTP ${r.status} · ${r.duration_ms} мс</div>
        </div>
        ${r.http_redirect && r.http_redirect.redirects_to_https != null
          ? `<span class="badge ${r.http_redirect.redirects_to_https ? 'ok' : 'bad'}">${r.http_redirect.redirects_to_https ? 'HTTP → HTTPS: редирект есть' : 'HTTP не перенаправляет на HTTPS'}</span>`
          : ''}
      </div>
      ${r.redirect_chain.length ? `<div class="sub" style="margin-top:8px">Редиректы: <span class="mono">${esc(r.redirect_chain.join(' → '))}</span></div>` : ''}
    </div>`);
    resultBox.appendChild(head);

    // Ключевые заголовки
    const hdrRows = Object.entries(r.headers || {}).map(([k, v]) => `<tr><th class="mono" style="width:220px">${esc(k)}</th><td class="mono">${esc(String(v).slice(0, 400))}</td></tr>`).join('');
    if (hdrRows) {
      resultBox.appendChild(el(`<div class="card"><h2>Полученные заголовки</h2><table class="tbl"><tbody>${hdrRows}</tbody></table></div>`));
    }

    const grid = el('<div class="grid cols-2"></div>');

    // CSP / HSTS
    if (r.csp) {
      grid.appendChild(el(`<div class="card"><h2>Content-Security-Policy</h2>
        <pre class="dump">${esc(r.csp.value)}</pre>
        ${r.csp.issues.length ? `<div class="chip-row">${r.csp.issues.map((i) => `<span class="badge warn">${esc(i)}</span>`).join('')}</div>` : '<span class="badge ok">без замечаний</span>'}
      </div>`));
    }
    if (r.hsts) {
      grid.appendChild(el(`<div class="card"><h2>Strict-Transport-Security</h2>
        <table class="tbl"><tbody>
          <tr><th>max-age</th><td class="mono">${r.hsts.max_age ?? '—'}${r.hsts.max_age ? ` (${Math.round(r.hsts.max_age / 86400)} дн.)` : ''}</td></tr>
          <tr><th>includeSubDomains</th><td>${r.hsts.include_subdomains ? '<span class="badge ok">да</span>' : '<span class="badge warn">нет</span>'}</td></tr>
          <tr><th>preload</th><td>${r.hsts.preload ? '<span class="badge ok">да</span>' : '<span class="badge">нет</span>'}</td></tr>
        </tbody></table>
      </div>`));
    }

    // TLS
    if (r.tls) {
      const days = r.tls.days_until_expiry;
      grid.appendChild(el(`<div class="card"><h2>TLS-сертификат</h2>
        <table class="tbl"><tbody>
          <tr><th style="width:130px">Субъект</th><td class="mono">${esc(r.tls.subject || '—')}</td></tr>
          <tr><th>Издатель</th><td class="mono">${esc(r.tls.issuer || '—')}</td></tr>
          <tr><th>Действителен до</th><td class="mono">${esc(r.tls.not_after || '—')}</td></tr>
          <tr><th>Осталось дней</th><td>${days != null ? `<span class="badge ${days < 0 ? 'bad' : days < 14 ? 'warn' : 'ok'}">${days}</span>` : '—'}</td></tr>
          ${(r.tls.san || []).length ? `<tr><th>SAN</th><td class="mono">${esc(r.tls.san.slice(0, 8).join(', '))}${r.tls.san.length > 8 ? '…' : ''}</td></tr>` : ''}
        </tbody></table>
      </div>`));
    }

    // Cookies
    if (r.cookies.length) {
      grid.appendChild(el(`<div class="card"><h2>Cookies (${r.cookies.length})</h2>
        <table class="tbl"><thead><tr><th>Имя</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>
          ${r.cookies.map((c) => `<tr>
            <td class="mono">${esc(c.name)}</td>
            <td>${c.secure ? '<span class="badge ok">да</span>' : '<span class="badge bad">нет</span>'}</td>
            <td>${c.httponly ? '<span class="badge ok">да</span>' : '<span class="badge warn">нет</span>'}</td>
            <td class="mono">${esc(c.samesite || '—')}</td>
          </tr>`).join('')}
        </tbody></table>
      </div>`));
    }

    // Утечки версий
    if (Object.keys(r.version_leaks).length) {
      grid.appendChild(el(`<div class="card"><h2>Утечки версий</h2>
        <table class="tbl"><tbody>
          ${Object.entries(r.version_leaks).map(([k, v]) => `<tr><th class="mono">${esc(k)}</th><td class="mono">${esc(v)}</td></tr>`).join('')}
        </tbody></table>
        <p class="sub" style="margin-bottom:0">Версии ПО облегчают подбор эксплоитов — скрывайте их.</p>
      </div>`));
    }
    resultBox.appendChild(grid);

    // Findings с копируемыми исправлениями
    const findings = el(`<div class="card"><h2>Находки и готовые исправления (${r.findings.length})</h2></div>`);
    for (const f of r.findings) {
      const row = el(`<div class="finding">
        <span class="badge ${STATUS_BADGE[f.status]}">${STATUS_TEXT[f.status]}</span>
        <div class="body">
          <div class="title">${esc(f.title)}</div>
          <div class="detail">${esc(f.detail)}</div>
        </div>
      </div>`);
      if (f.fix) {
        const fixBox = el(`<div class="fix row" style="flex-wrap:nowrap">
          <code class="mono grow" style="font-size:11px;background:var(--bg-paper);border:1px solid var(--line);border-radius:7px;padding:5px 8px;overflow-x:auto;white-space:nowrap">${esc(f.fix)}</code>
        </div>`);
        fixBox.appendChild(copyButton(f.fix, 'Строка заголовка скопирована'));
        row.querySelector('.body').appendChild(fixBox);
      }
      findings.appendChild(row);
    }
    resultBox.appendChild(findings);
  }
}
