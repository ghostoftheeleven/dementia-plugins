// EML / MSG Analyzer — разбор писем: фишинг, вложения, QR, ссылки.
import { esc, el, download, loading } from '/static/app.js';

export async function render(page, params, { navigate }) {
  page.appendChild(el(`<div class="card">
    <h2>Анализ письма</h2>
    <p class="sub">Перетащите .eml или .msg либо вставьте исходный текст письма (RFC 5322). Анализ выполняется в памяти контейнера: конверт, аутентификация SPF/DKIM/DMARC, цепочка доставки, вложения, QR-коды, ссылки и оценка фишинга.</p>
    <div class="drop" id="drop">
      <div style="font-weight:600;margin-bottom:4px">Перетащите .eml / .msg сюда</div>
      <div class="sub">или вставьте исходник письма ниже</div>
      <button type="button" class="sec" style="margin-top:12px">Выбрать файл</button>
      <input type="file" id="file-input" style="display:none" accept=".eml,.msg">
    </div>
    <div class="row" style="margin-top:12px;align-items:flex-end">
      <div class="grow">
        <textarea id="raw-input" rows="4" placeholder="From: …&#10;To: …&#10;Subject: …&#10;&#10;(тело письма)"></textarea>
      </div>
    </div>
    <div class="row" style="margin-top:10px">
      <button type="button" id="analyze-raw">Анализировать текст</button>
    </div>
    <div id="scan-status" class="empty-note"></div>
  </div>`));
  const resultBox = el('<div id="result"></div>');
  page.appendChild(resultBox);

  const drop = page.querySelector('#drop');
  const input = page.querySelector('#file-input');
  const status = page.querySelector('#scan-status');

  drop.onclick = () => input.click();
  input.onchange = () => { if (input.files[0]) scanFile(input.files[0]); };
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    if (e.dataTransfer.files[0]) scanFile(e.dataTransfer.files[0]);
  };
  page.querySelector('#analyze-raw').onclick = () => {
    const raw = page.querySelector('#raw-input').value;
    if (!raw.trim()) { status.innerHTML = '<span style="color:var(--warn)">Вставьте исходный текст письма</span>'; return; }
    scanRaw(raw);
  };

  async function parseJsonResponse(resp) {
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      throw new Error(resp.ok ? 'Некорректный ответ сервера' : `Ошибка сервера (HTTP ${resp.status})`);
    }
    if (!resp.ok) throw new Error((data && data.error) || `Ошибка анализа (HTTP ${resp.status})`);
    return data;
  }

  async function scanFile(file) {
    loading(status, `Анализ «${file.name}»…`);
    resultBox.innerHTML = '';
    try {
      const fd = new FormData();
      fd.append('file', file, file.name);
      const resp = await fetch('/api/eml/analyze', { method: 'POST', body: fd });
      const data = await parseJsonResponse(resp);
      status.innerHTML = '';
      renderReport(data);
    } catch (err) {
      status.innerHTML = `<span style="color:var(--bad)">${esc(err.message)}</span>`;
    } finally {
      input.value = '';
    }
  }

  async function scanRaw(raw) {
    loading(status, 'Анализ письма…');
    resultBox.innerHTML = '';
    try {
      const resp = await fetch('/api/eml/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw }),
      });
      const data = await parseJsonResponse(resp);
      status.innerHTML = '';
      renderReport(data);
    } catch (err) {
      status.innerHTML = `<span style="color:var(--bad)">${esc(err.message)}</span>`;
    }
  }

  function scoreBadge(score) {
    const cls = score >= 60 ? 'bad' : score >= 30 ? 'warn' : 'ok';
    const text = score >= 60 ? 'Высокая вероятность фишинга' : score >= 30 ? 'Подозрительное письмо' : 'Явных признаков фишинга нет';
    return `<span class="badge ${cls}" style="font-size:12.5px;padding:5px 12px">${text}</span>`;
  }

  function domainOf(addr) {
    const m = String(addr || '').match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
    return m ? m[1] : null;
  }

  function renderReport(r) {
    resultBox.innerHTML = '';
    const wrap = el(`<div class="card">
      <div class="row" style="justify-content:space-between;flex-wrap:wrap">
        <div class="row">
          <span class="grade ${r.phishing_score >= 60 ? 'low' : r.phishing_score >= 30 ? 'mid' : 'good'}">${r.phishing_score}</span>
          <div>
            ${scoreBadge(r.phishing_score)}
            <div class="sub" style="margin:4px 0 0">${esc(r.filename)} · ${(r.size / 1024).toFixed(1)} КБ · ${r.format.toUpperCase()} · ${r.duration_ms} мс</div>
          </div>
        </div>
        <button type="button" class="sec sm" id="dl">Скачать JSON</button>
      </div>
      <div class="tabs" style="margin-top:14px">
        <button class="tab active" data-tab="summary" type="button">Сводка и риски</button>
        <button class="tab" data-tab="headers" type="button">Заголовки и маршрут</button>
        <button class="tab" data-tab="body" type="button">Тело письма</button>
        <button class="tab" data-tab="attachments" type="button">Вложения и QR${r.attachments.length ? ` (${r.attachments.length})` : ''}</button>
        <button class="tab" data-tab="links" type="button">Ссылки и IoC${r.ioc_hits.length ? ` (${r.ioc_hits.length})` : ''}</button>
      </div>
      <div id="tab-content"></div>
    </div>`);
    resultBox.appendChild(wrap);
    wrap.querySelector('#dl').onclick = () => download('midnight-eml-report.json', JSON.stringify(r, null, 2));

    const content = wrap.querySelector('#tab-content');
    const tabs = {
      summary: () => tabSummary(r),
      headers: () => tabHeaders(r),
      body: () => tabBody(r),
      attachments: () => tabAttachments(r),
      links: () => tabLinks(r),
    };
    wrap.querySelectorAll('.tab').forEach((tab) => {
      tab.onclick = () => {
        wrap.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === tab));
        content.innerHTML = '';
        content.appendChild(tabs[tab.dataset.tab]());
      };
    });
    content.appendChild(tabs.summary());
  }

  function tabSummary(r) {
    const box = el('<div></div>');
    const env = r.envelope;
    const rows = [
      ['От (From)', env.from], ['Кому (To)', env.to], ['Reply-To', env.reply_to],
      ['Return-Path', env.return_path], ['Тема', env.subject], ['Дата', env.date], ['Message-ID', env.message_id],
    ].filter(([, v]) => v);
    box.appendChild(el(`<h3>Конверт</h3>`));
    box.appendChild(el(`<table class="tbl"><tbody>${rows.map(([k, v]) => `<tr><th style="width:130px">${k}</th><td class="mono">${esc(v)}</td></tr>`).join('')}</tbody></table>`));

    if (r.mismatches.length) {
      box.appendChild(el(`<div class="card" style="background:var(--bad-soft);border-color:var(--bad);margin-top:12px">
        <strong style="color:var(--bad)">Несоответствие адресов</strong>
        <p class="sub" style="margin:4px 0 0">${r.mismatches.includes('from_reply_to') ? 'Reply-To указывает на другой домен — ответы уйдут не отправителю. ' : ''}${r.mismatches.includes('from_return_path') ? 'Return-Path не совпадает с From — признак подделки отправителя.' : ''}</p>
      </div>`));
    }

    if (r.signals.length) {
      box.appendChild(el(`<h3>Сработавшие сигналы (${r.signals.length})</h3>`));
      for (const sig of [...r.signals].sort((a, b) => b.weight - a.weight)) {
        box.appendChild(el(`<div class="finding">
          <span class="badge ${sig.weight >= 30 ? 'bad' : sig.weight >= 15 ? 'warn' : 'info'}">+${sig.weight}</span>
          <div class="body"><div class="detail" style="color:var(--ink)">${esc(sig.explanation)}</div></div>
        </div>`));
      }
    } else {
      box.appendChild(el('<p class="empty-note">Сигналов риска не обнаружено.</p>'));
    }

    // Pivoting: Email Security с DKIM-селектором, OSINT по домену отправителя
    const senderDomain = domainOf(r.envelope.from);
    const dkimSel = (r.authentication.dkim_signatures[0] || {}).selector;
    const pivots = el('<div class="row" style="margin-top:14px"></div>');
    if (senderDomain) {
      const btnEs = el(`<button type="button" class="sec sm pivot-btn">Проверить домен ${esc(senderDomain)} в Email Security${dkimSel ? ` (селектор ${esc(dkimSel)})` : ''}</button>`);
      btnEs.onclick = () => navigate('email-security', { prefill: senderDomain, selectors: dkimSel ? [dkimSel] : [], autorun: true });
      pivots.appendChild(btnEs);
      const btnOs = el('<button type="button" class="sec sm pivot-btn">Проверить в OSINT Hub</button>');
      btnOs.onclick = () => navigate('osint', { prefill: senderDomain, autorun: true });
      pivots.appendChild(btnOs);
    }
    box.appendChild(pivots);
    return box;
  }

  function tabHeaders(r) {
    const box = el('<div></div>');
    const auth = r.authentication;
    const badgeFor = (v) => v === 'pass' ? 'ok' : v === 'fail' || v === 'softfail' ? 'bad' : v ? 'warn' : '';
    box.appendChild(el(`<h3>Аутентификация</h3>
      <div class="chip-row">
        <span class="badge ${badgeFor(auth.spf)}">SPF: ${esc(auth.spf || 'нет данных')}</span>
        <span class="badge ${badgeFor(auth.dkim)}">DKIM: ${esc(auth.dkim || 'нет данных')}</span>
        <span class="badge ${badgeFor(auth.dmarc)}">DMARC: ${esc(auth.dmarc || 'нет данных')}</span>
      </div>`));
    if (auth.dkim_signatures.length) {
      box.appendChild(el(`<table class="tbl"><thead><tr><th>DKIM-подпись</th><th>Домен (d=)</th><th>Селектор (s=)</th></tr></thead><tbody>
        ${auth.dkim_signatures.map((s) => `<tr><td class="mono" style="max-width:280px;overflow:hidden;text-overflow:ellipsis">${esc((s.raw || '').slice(0, 80))}…</td><td class="mono">${esc(s.domain || '—')}</td><td class="mono">${esc(s.selector || '—')}</td></tr>`).join('')}
      </tbody></table>`));
    }

    if (r.received_chain.length) {
      box.appendChild(el('<h3>Цепочка доставки (Received)</h3>'));
      box.appendChild(el(`<table class="tbl"><thead><tr><th>#</th><th>От сервера</th><th>Принят сервером</th><th>IP</th><th>Задержка</th><th>Время</th></tr></thead><tbody>
        ${r.received_chain.map((hop) => `<tr>
          <td class="mono">${hop.index + 1}</td>
          <td class="mono">${esc(hop.from || '—')}</td>
          <td class="mono">${esc(hop.by || '—')}</td>
          <td class="mono">${esc((hop.ips || []).join(', ') || '—')}</td>
          <td class="mono">${hop.delay_seconds != null ? hop.delay_seconds + ' с' : '—'}</td>
          <td class="mono">${esc(hop.timestamp ? hop.timestamp.replace('T', ' ').slice(0, 19) : '—')}</td>
        </tr>`).join('')}
      </tbody></table>`));
    }

    const headerRows = Object.entries(r.headers || {}).slice(0, 100)
      .map(([k, v]) => `<tr><th class="mono" style="width:190px">${esc(k)}</th><td class="mono">${esc(String(v).slice(0, 500))}</td></tr>`).join('');
    box.appendChild(el(`<h3>Все заголовки</h3><table class="tbl"><tbody>${headerRows}</tbody></table>`));
    return box;
  }

  function tabBody(r) {
    const box = el('<div></div>');
    if (!r.text_body && !r.html_body) {
      box.appendChild(el('<p class="empty-note">Тело письма пусто.</p>'));
      return box;
    }
    const switcher = el(`<div class="row" style="margin-bottom:10px">
      ${r.text_body ? '<button type="button" class="sec sm" data-mode="text">Текст</button>' : ''}
      ${r.html_body ? '<button type="button" class="sec sm" data-mode="html">Безопасный HTML</button>' : ''}
    </div>`);
    const view = el('<div></div>');
    box.appendChild(switcher);
    box.appendChild(view);
    const show = (mode) => {
      switcher.querySelectorAll('button').forEach((b) => b.classList.toggle('sec', b.dataset.mode !== mode));
      if (mode === 'html') {
        view.innerHTML = '';
        const note = el('<p class="sub">HTML отображается в изолированном sandbox-iframe: скрипты, формы и внешние ресурсы заблокированы.</p>');
        const frame = document.createElement('iframe');
        frame.className = 'iframe-sandbox';
        frame.setAttribute('sandbox', '');
        frame.srcdoc = r.html_body;
        view.appendChild(note);
        view.appendChild(frame);
      } else {
        view.innerHTML = `<pre class="dump">${esc(r.text_body || '(текстовая часть отсутствует)')}</pre>`;
      }
    };
    switcher.querySelectorAll('button').forEach((b) => { b.onclick = () => show(b.dataset.mode); });
    show(r.text_body ? 'text' : 'html');
    return box;
  }

  function tabAttachments(r) {
    const box = el('<div></div>');
    if (!r.attachments.length) {
      box.appendChild(el('<p class="empty-note">Вложений нет.</p>'));
    }
    for (const att of r.attachments) {
      const warn = att.extension_spoofed
        ? `<div style="color:var(--bad);font-size:12px;margin-top:4px">⚠ Подмена типа: ${esc(att.spoof_reason || 'расширение не соответствует содержимому')}</div>`
        : att.executable
          ? '<div style="color:var(--warn);font-size:12px;margin-top:4px">⚠ Исполняемый файл / скрипт</div>'
          : '';
      box.appendChild(el(`<div class="card" style="background:var(--bg-paper)">
        <div class="row" style="justify-content:space-between">
          <strong class="mono">${esc(att.filename)}</strong>
          <span class="badge ${att.extension_spoofed || att.executable ? 'bad' : ''}">${(att.size / 1024).toFixed(1)} КБ</span>
        </div>
        <table class="tbl" style="margin-top:8px"><tbody>
          <tr><th style="width:150px">Заявленный тип</th><td class="mono">${esc(att.declared_mime)}</td></tr>
          <tr><th>Реальный тип</th><td class="mono">${esc(att.real_mime)} (${esc(att.real_family)})</td></tr>
          <tr><th>MD5</th><td class="mono">${esc(att.md5)}</td></tr>
          <tr><th>SHA-1</th><td class="mono">${esc(att.sha1)}</td></tr>
          <tr><th>SHA-256</th><td class="mono">${esc(att.sha256)}</td></tr>
        </tbody></table>
        ${warn}
      </div>`));
    }
    if (r.qr_scan_note) {
      box.appendChild(el(`<p class="sub" style="color:var(--warn)">${esc(r.qr_scan_note)}</p>`));
    }
    if (r.qr_codes.length) {
      box.appendChild(el('<h3>QR-коды (quishing)</h3>'));
      for (const qr of r.qr_codes) {
        const row = el(`<div class="finding">
          <span class="badge bad">QR</span>
          <div class="body">
            <div class="title mono">${esc(qr.data)}</div>
            <div class="detail">Вложение: ${esc(qr.attachment)} · тип: ${esc(qr.type)}</div>
          </div>
        </div>`);
        const pivot = el('<button type="button" class="sec sm" style="margin-top:4px">Проверить URL в OSINT Hub</button>');
        pivot.onclick = () => navigate('osint', { prefill: qr.data, autorun: true });
        row.querySelector('.body').appendChild(pivot);
        box.appendChild(row);
      }
    }
    return box;
  }

  function tabLinks(r) {
    const box = el('<div></div>');
    if (r.ioc_hits.length) {
      box.appendChild(el(`<div class="card" style="background:var(--bad-soft);border-color:var(--bad)">
        <strong style="color:var(--bad)">Совпадения с базой IoC (${r.ioc_hits.length})</strong>
        ${r.ioc_hits.map((h) => `<div style="margin-top:6px"><span class="badge bad">${esc(h.family)}</span> <span class="mono">${esc(h.indicator)}</span> <span class="sub">— ${esc(h.context)}</span></div>`).join('')}
      </div>`));
    }
    if (r.urls.length) {
      box.appendChild(el('<h3>Ссылки</h3>'));
      for (const url of r.urls) {
        const suspicious = (r.suspicious_urls || []).find((s) => s.url === url);
        const row = el(`<div class="finding">
          <div class="body">
            <div class="title mono" style="word-break:break-all">${esc(url)}</div>
            ${suspicious ? `<div class="detail" style="color:var(--warn)">⚠ ${esc(suspicious.reason)}</div>` : ''}
          </div>
        </div>`);
        const pivot = el('<button type="button" class="sec sm">OSINT</button>');
        pivot.onclick = () => navigate('osint', { prefill: url, autorun: true });
        row.appendChild(pivot);
        box.appendChild(row);
      }
    } else {
      box.appendChild(el('<p class="empty-note">Ссылки в письме не найдены.</p>'));
    }
    if (r.domains.length) {
      box.appendChild(el(`<h3>Домены</h3><div class="chip-row">${r.domains.map((d) => `<span class="badge">${esc(d)}</span>`).join('')}</div>`));
    }
    return box;
  }
}
