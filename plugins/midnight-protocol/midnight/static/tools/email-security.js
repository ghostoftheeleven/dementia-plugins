// Email Security — аудит SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI домена.
import { esc, el, apiPost, gradeClass } from '/static/app.js';

const STATUS_BADGE = { pass: 'ok', warn: 'warn', fail: 'bad' };
const STATUS_TEXT = { pass: 'OK', warn: 'Внимание', fail: 'Проблема' };

export async function render(page, params = {}) {
  page.appendChild(el(`<div class="card">
    <h2>Аудит почтовой безопасности домена</h2>
    <p class="sub">Проверка SPF (включая лимит 10 DNS-запросов RFC 7208), DKIM (36 стандартных селекторов + свои), DMARC, MTA-STS, TLS-RPT и BIMI. Запросы — только к публичным DNS, ничего не сохраняется.</p>
    <div class="row" style="align-items:flex-end">
      <div class="grow">
        <label class="lbl">Домен, email или URL</label>
        <input type="text" id="domain" placeholder="example.com или user@example.com" value="${esc(params.prefill || '')}">
      </div>
      <div>
        <label class="lbl">DKIM-селекторы (до 5, через запятую)</label>
        <input type="text" id="selectors" placeholder="default, google, selector1" value="${esc((params.selectors || []).join(', '))}" style="width:250px">
      </div>
      <button type="button" id="go">Проверить</button>
    </div>
    <div id="scan-status" class="empty-note"></div>
  </div>`));
  const resultBox = el('<div></div>');
  page.appendChild(resultBox);

  const status = page.querySelector('#scan-status');
  const run = async () => {
    const domain = page.querySelector('#domain').value.trim();
    if (!domain) return;
    const selectors = page.querySelector('#selectors').value.split(',').map((s) => s.trim()).filter(Boolean).slice(0, 5);
    status.innerHTML = '<span class="spinner"></span>Проверка DNS-записей…';
    resultBox.innerHTML = '';
    try {
      const data = await apiPost('/api/email-security', { domain, selectors });
      status.innerHTML = '';
      renderReport(data);
    } catch (err) {
      status.innerHTML = `<span style="color:var(--bad)">${esc(err.message)}</span>`;
    }
  };
  page.querySelector('#go').onclick = run;
  page.querySelector('#domain').onkeydown = (e) => { if (e.key === 'Enter') run(); };
  if (params.autorun && params.prefill) run();

  function kv(rows) {
    return `<table class="tbl"><tbody>${rows.filter(([, v]) => v != null && v !== '').map(([k, v]) => `<tr><th style="width:170px">${k}</th><td class="mono">${esc(v)}</td></tr>`).join('')}</tbody></table>`;
  }

  function renderReport(r) {
    resultBox.innerHTML = '';
    const head = el(`<div class="card">
      <div class="row">
        <span class="grade ${gradeClass(r.grade)}">${esc(r.grade)}</span>
        <div>
          <h2 style="margin:0" class="mono">${esc(r.domain)}</h2>
          <div class="sub" style="margin:2px 0 0">${r.duration_ms} мс · MX: ${r.mx.length ? esc(r.mx.map((m) => m.host).slice(0, 3).join(', ')) : 'нет'}</div>
        </div>
      </div>
    </div>`);
    resultBox.appendChild(head);

    const grid = el('<div class="grid cols-2"></div>');

    // SPF
    const spfMechs = (r.spf.mechanisms || []).map((m) => `<span class="badge" style="margin:2px">${esc(m.term)}</span>`).join('');
    grid.appendChild(el(`<div class="card">
      <h2>SPF ${r.spf.present ? `<span class="badge ok">есть</span>` : '<span class="badge bad">нет</span>'}</h2>
      ${r.spf.present ? `
        ${kv([['Запись', r.spf.record], ['Политика all', r.spf.all_policy], ['DNS lookups', `${r.spf.dns_lookups} / ${r.spf.lookups_limit}`]])}
        <div class="chip-row">${spfMechs}</div>` : '<p class="empty-note">TXT-запись v=spf1 не найдена.</p>'}
    </div>`));

    // DMARC
    grid.appendChild(el(`<div class="card">
      <h2>DMARC ${r.dmarc.present ? `<span class="badge ok">есть</span>` : '<span class="badge bad">нет</span>'}</h2>
      ${r.dmarc.present ? kv([
        ['Запись', r.dmarc.record], ['Политика (p)', r.dmarc.p], ['Поддомены (sp)', r.dmarc.sp],
        ['Покрытие (pct)', r.dmarc.pct != null ? r.dmarc.pct + '%' : null],
        ['Отчёты (rua)', (r.dmarc.rua || []).join(', ')], ['Форензика (ruf)', (r.dmarc.ruf || []).join(', ')],
      ]) : '<p class="empty-note">Запись _dmarc не найдена.</p>'}
    </div>`));

    // DKIM
    const keys = (r.dkim.keys || []).map((k) => `<tr>
      <td class="mono">${esc(k.selector)}</td>
      <td class="mono">${esc(k.key_type || '?')}</td>
      <td class="mono">${k.bits ? k.bits + ' бит' : '—'}</td>
      <td>${k.revoked ? '<span class="badge warn">отозван</span>' : k.key_valid === false ? '<span class="badge bad">повреждён</span>' : '<span class="badge ok">активен</span>'}</td>
    </tr>`).join('');
    grid.appendChild(el(`<div class="card">
      <h2>DKIM ${r.dkim.present ? `<span class="badge ok">${r.dkim.keys.length} ключ.</span>` : '<span class="badge warn">не найден</span>'}</h2>
      ${r.dkim.present
        ? `<table class="tbl"><thead><tr><th>Селектор</th><th>Алгоритм</th><th>Длина</th><th>Статус</th></tr></thead><tbody>${keys}</tbody></table>`
        : `<p class="empty-note">Проверено селекторов: ${r.dkim.checked_selectors}. Если используется нестандартный — укажите его в поле выше.</p>`}
    </div>`));

    // MTA-STS / TLS-RPT / BIMI
    const mtaMode = r.mta_sts.policy ? (r.mta_sts.policy.mode || '—') : null;
    grid.appendChild(el(`<div class="card">
      <h2>MTA-STS / TLS-RPT / BIMI</h2>
      ${kv([
        ['MTA-STS запись', r.mta_sts.dns_record],
        ['Режим', mtaMode],
        ['MX из политики', r.mta_sts.policy ? (r.mta_sts.policy.mx || []).join(', ') : null],
        ['Ошибка политики', r.mta_sts.policy_error],
        ['TLS-RPT', r.tls_rpt.present ? r.tls_rpt.record : null],
        ['BIMI', r.bimi.present ? r.bimi.record : null],
      ])}
      ${!r.mta_sts.dns_record && !r.tls_rpt.present && !r.bimi.present ? '<p class="empty-note">Записей MTA-STS, TLS-RPT и BIMI не найдено.</p>' : ''}
    </div>`));

    resultBox.appendChild(grid);

    // Findings
    const findings = el(`<div class="card"><h2>Находки и рекомендации (${r.findings.length})</h2></div>`);
    for (const f of r.findings) {
      const row = el(`<div class="finding">
        <span class="badge ${STATUS_BADGE[f.status]}">${STATUS_TEXT[f.status]}</span>
        <div class="body">
          <div class="title">${esc(f.title)}</div>
          <div class="detail">${esc(f.detail)}</div>
          ${f.recommendation ? `<div class="detail" style="color:var(--info);margin-top:4px">→ ${esc(f.recommendation)}</div>` : ''}
        </div>
      </div>`);
      findings.appendChild(row);
    }
    resultBox.appendChild(findings);
  }
}
