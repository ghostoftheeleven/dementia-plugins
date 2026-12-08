// IoC / Артефакты — анализ логов и архивов на индикаторы компрометации.
import { esc, el, toast, download, loading, copyButton } from '/static/app.js';

const SEV_ORDER = { high: 0, medium: 1, low: 2 };
const SEV_BADGE = { high: 'bad', medium: 'warn', low: 'info' };
const VERDICT = {
  ioc_detected: ['bad', 'Обнаружены индикаторы компрометации (IoC)'],
  warnings: ['warn', 'Подозрительные совпадения — требуется проверка'],
  clean: ['ok', 'Признаков компрометации по встроенным базам не найдено'],
};

export async function render(page) {
  page.appendChild(el(`<div class="card">
    <h2>Анализ артефактов</h2>
    <p class="sub">Загрузите логи или архивы (sysdiagnose iPhone, bugreport/logcat Android, DNS/сетевые дампы — .zip/.tar/.txt/.json/.plist/.ips до 50 МБ). Проверка по базам Pegasus, Predator, TriangleDB, Candiru, Graphite, QuaDream выполняется в оперативной памяти контейнера.</p>
    <div class="drop" id="drop">
      <div style="font-weight:600;margin-bottom:4px">Перетащите файл или архив сюда</div>
      <div class="sub">ZIP, TAR, TAR.GZ, LOG, TXT, JSON, PLIST, IPS · до 50 МБ</div>
      <button type="button" class="sec" style="margin-top:12px">Выбрать файл</button>
      <input type="file" id="file-input" style="display:none">
    </div>
    <div id="scan-status" class="empty-note"></div>
  </div>`));
  const resultBox = el('<div id="result"></div>');
  page.appendChild(resultBox);

  const drop = page.querySelector('#drop');
  const input = page.querySelector('#file-input');
  const status = page.querySelector('#scan-status');
  let lastReport = null;

  drop.onclick = () => input.click();
  input.onchange = () => { if (input.files[0]) scan(input.files[0]); };
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    if (e.dataTransfer.files[0]) scan(e.dataTransfer.files[0]);
  };

  async function scan(file) {
    status.innerHTML = '';
    loading(status, `Анализ «${file.name}»…`);
    resultBox.innerHTML = '';
    try {
      const fd = new FormData();
      fd.append('file', file, file.name);
      const resp = await fetch('/api/scan', { method: 'POST', body: fd });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Ошибка анализа');
      lastReport = data;
      status.innerHTML = '';
      renderReport(data);
    } catch (err) {
      status.innerHTML = `<span style="color:var(--bad)">${esc(err.message)}</span>`;
    } finally {
      input.value = '';
    }
  }

  function renderReport(r) {
    const [verdictClass, verdictText] = VERDICT[r.verdict] || VERDICT.clean;
    const sorted = [...r.findings].sort((a, b) => (SEV_ORDER[a.severity] ?? 3) - (SEV_ORDER[b.severity] ?? 3));
    const rows = sorted.map((f) => `<tr>
      <td class="mono">${esc(f.family)}</td>
      <td><span class="badge ${SEV_BADGE[f.severity] || ''}">${esc(f.severity)}</span></td>
      <td class="mono">${esc(f.indicator)}</td>
      <td class="mono">${esc(f.file)}</td>
      <td>${esc(f.context)}</td>
    </tr>`).join('');

    const card = el(`<div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:8px">
        <span class="badge ${verdictClass}" style="font-size:12.5px;padding:5px 12px">${verdictText}</span>
        <button type="button" class="sec sm" id="dl">Скачать JSON</button>
      </div>
      <div class="stat-grid">
        <div class="stat"><div class="k">Файл</div><div class="v">${esc(r.filename)}</div></div>
        <div class="stat"><div class="k">Проверено файлов</div><div class="v">${r.scanned_files}</div></div>
        <div class="stat"><div class="k">Правил IoC</div><div class="v">${r.rules_checked}</div></div>
        <div class="stat"><div class="k">Время</div><div class="v">${r.duration_ms} мс</div></div>
      </div>
      ${r.truncated ? '<p class="sub" style="color:var(--warn)">Архив обработан частично: сработал лимит объёма распаковки или числа файлов (защита от zip-бомб).</p>' : ''}
      ${r.findings.length
        ? `<table class="tbl"><thead><tr><th>Семейство</th><th>Уровень</th><th>Индикатор</th><th>Файл</th><th>Описание</th></tr></thead><tbody>${rows}</tbody></table>`
        : '<p class="empty-note">Совпадений не обнаружено.</p>'}
    </div>`);
    resultBox.innerHTML = '';
    resultBox.appendChild(card);
    card.querySelector('#dl').onclick = () => download('midnight-ioc-report.json', JSON.stringify(lastReport, null, 2));
    void copyButton; void toast;
  }
}
