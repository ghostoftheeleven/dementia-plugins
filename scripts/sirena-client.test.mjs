import assert from 'node:assert/strict';
import test from 'node:test';

const { mount } = await import('../plugins/sirena/client.mjs');

function analyticsPayload(overrides = {}) {
  return {
    days: 7,
    total_events: 128,
    total_alerts: 9,
    open_alerts: 4,
    affected_nodes: 3,
    daily: [
      { date: '2026-12-07', events: 20, alerts: 2 },
      { date: '2026-12-08', events: 31, alerts: 3 },
      { date: '2026-12-09', events: 77, alerts: 4 },
    ],
    groups: [
      { source: '203.0.113.7', nodes: ['DE-1', 'EU-2', 'US-3'], count: 37, severity: 'high', last_at: '2026-12-12T10:30:00.000Z' },
      { source: '198.51.100.8', nodes: ['DE-1'], count: 11, severity: 'medium', last_at: '2026-12-12T11:30:00.000Z' },
    ],
    categories: [
      { category: 'ssh', count: 70 },
      { category: 'web', count: 34 },
    ],
    actions: [
      { ts: '2026-12-12T12:00:00.000Z', action: 'status_change', actor: 'operator', detail: 'Инцидент #12 «Перебор SSH»: статус open → ack' },
    ],
    ...overrides,
  };
}

async function flush() {
  await new Promise((resolve) => setTimeout(resolve, 25));
}

async function harness(api, section = 'analytics') {
  const listeners = { container: {}, document: {} };
  const add = (scope) => (type, fn) => { (listeners[scope][type] ||= []).push(fn); };
  const remove = (scope) => (type, fn) => {
    listeners[scope][type] = (listeners[scope][type] || []).filter((candidate) => candidate !== fn);
  };
  const container = {
    innerHTML: '',
    addEventListener: add('container'),
    removeEventListener: remove('container'),
    querySelector: () => null,
    contains: () => true,
  };
  const previousDocument = globalThis.document;
  const previousHTMLElement = globalThis.HTMLElement;
  globalThis.document = {
    activeElement: null,
    addEventListener: add('document'),
    removeEventListener: remove('document'),
  };
  globalThis.HTMLElement = class {};

  const dispose = mount(container, {
    pluginId: 'sirena',
    section,
    readOnly: false,
    apiFetch: api,
    toast: () => {},
    confirm: async () => true,
  });

  const fireClick = async (dataset) => {
    const el = {
      dataset,
      hasAttribute: (name) => Object.keys(dataset).some((key) => `data-${key.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)}` === name),
    };
    const event = { target: { closest: () => el }, stopPropagation: () => {} };
    for (const fn of [...(listeners.container.click || [])]) await fn(event);
    await flush();
  };

  const cleanup = () => {
    dispose();
    if (previousDocument === undefined) delete globalThis.document;
    else globalThis.document = previousDocument;
    if (previousHTMLElement === undefined) delete globalThis.HTMLElement;
    else globalThis.HTMLElement = previousHTMLElement;
  };

  const searchBlocks = (value) => {
    const target = { value, hasAttribute: (name) => name === 'data-block-search' };
    for (const fn of listeners.container.input) fn({ target });
  };
  return { container, fireClick, searchBlocks, cleanup };
}

test('Аналитика: контрактные блоки, корреляция только между нодами и отсутствие автореагирования', async () => {
  const calls = [];
  const api = async (path) => {
    calls.push(path);
    if (path.includes('/analytics?')) return analyticsPayload();
    if (path.endsWith('/nodes')) return { nodes: [] };
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    return {};
  };
  const h = await harness(api);
  try {
    await flush();
    const html = h.container.innerHTML;
    assert.ok(calls.some((path) => path.includes('/analytics?days=7')));
    assert.match(html, />Аналитика</);
    assert.match(html, /aria-label="Период аналитики"/);
    assert.match(html, /data-analytics-days="1"[^>]*>Сегодня UTC/);
    assert.match(html, /data-analytics-days="30"[^>]*>30 дней/);
    assert.match(html, /aria-label="Динамика событий и инцидентов по дням"/);
    assert.match(html, /Категории событий/);
    assert.match(html, /data-filter-category="ssh"/);
    assert.match(html, /Скоррелированные источники/);
    assert.match(html, /203\.0\.113\.7/);
    assert.match(html, /DE-1/);
    assert.match(html, /EU-2/);
    assert.match(html, /data-analytics-source="203\.0\.113\.7"/);
    assert.doesNotMatch(html, /198\.51\.100\.8/);
    assert.match(html, /Лента действий операторов/);
    assert.match(html, /Изменение статуса инцидента/);
    assert.match(html, /статус Открыт → В работе/);
    assert.match(html, /operator/);
    assert.match(html, /не запускает автоматическое реагирование/);
    assert.doesNotMatch(html, /data-block-ip="203\.0\.113\.7"/);
    assert.match(html, /grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4/);
    assert.match(html, /grid grid-cols-1 xl:grid-cols-5/);
    assert.equal((html.match(/data-refresh/g) || []).length, 1);
  } finally {
    h.cleanup();
  }
});

test('Аналитика: выбор периода и защита от устаревших ответов', async () => {
  const pending = new Map();
  const calls = [];
  const payloadFor = (days, source) => analyticsPayload({
    days,
    total_events: days * 100,
    daily: [{ date: '2026-12-12', events: days * 100, alerts: 1 }],
    groups: [{ source, nodes: ['DE-1', 'EU-2'], count: 10, severity: 'critical', last_at: '2026-12-12T12:00:00.000Z' }],
    categories: [],
    actions: [],
  });
  const api = (path) => {
    calls.push(path);
    if (path.includes('/analytics?')) {
      const days = new URLSearchParams(path.split('?')[1]).get('days');
      return new Promise((resolve) => pending.set(days, resolve));
    }
    if (path.endsWith('/nodes')) return Promise.resolve({ nodes: [] });
    if (path.endsWith('/blocks?active_only=1')) return Promise.resolve({ blocks: [] });
    return Promise.resolve({});
  };
  const h = await harness(api);
  try {
    await flush();
    await h.fireClick({ analyticsDays: '1' });
    await h.fireClick({ analyticsDays: '30' });
    assert.deepEqual(calls.filter((path) => path.includes('/analytics?')).map((path) => path.split('days=')[1]), ['7', '1', '30']);

    pending.get('30')(payloadFor(30, '203.0.113.30'));
    await flush();
    assert.match(h.container.innerHTML, /203\.0\.113\.30/);

    pending.get('7')(payloadFor(7, '203.0.113.77'));
    pending.get('1')(payloadFor(1, '203.0.113.1'));
    await flush();
    assert.match(h.container.innerHTML, /203\.0\.113\.30/);
    assert.doesNotMatch(h.container.innerHTML, /203\.0\.113\.77/);
    assert.doesNotMatch(h.container.innerHTML, /203\.0\.113\.1/);
    assert.match(h.container.innerHTML, /data-analytics-days="30" aria-pressed="true"/);
  } finally {
    h.cleanup();
  }
});

test('Аналитика: переход от скоррелированного источника к фильтру событий', async () => {
  const calls = [];
  const api = async (path) => {
    calls.push(path);
    if (path.includes('/analytics?')) return analyticsPayload();
    if (path.includes('/events?')) return { events: [], total: 0 };
    if (path.endsWith('/nodes')) return { nodes: [] };
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    return {};
  };
  const h = await harness(api);
  try {
    await flush();
    await h.fireClick({ analyticsSource: '203.0.113.7' });
    assert.match(h.container.innerHTML, /Лента событий/);
    assert.match(h.container.innerHTML, /data-f="src_ip" value="203\.0\.113\.7"/);
    assert.ok(calls.some((path) => path.includes('/events?') && decodeURIComponent(path).includes('src_ip=203.0.113.7')));
  } finally {
    h.cleanup();
  }
});

test('Аналитика: ошибка с повторной загрузкой и пустое состояние', async () => {
  let fail = true;
  const api = async (path) => {
    if (path.includes('/analytics?')) {
      if (fail) throw new Error('backend unavailable');
      return analyticsPayload();
    }
    if (path.endsWith('/nodes')) return { nodes: [] };
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    return {};
  };
  const h = await harness(api);
  try {
    await flush();
    assert.match(h.container.innerHTML, /Аналитика временно недоступна/);
    assert.match(h.container.innerHTML, /backend unavailable/);
    fail = false;
    await h.fireClick({ refresh: '' });
    assert.match(h.container.innerHTML, /Дневная динамика/);
    assert.doesNotMatch(h.container.innerHTML, /Аналитика временно недоступна/);
  } finally {
    h.cleanup();
  }

  const empty = await harness(async (path) => {
    if (path.includes('/analytics?')) return analyticsPayload({
      total_events: 0,
      total_alerts: 0,
      open_alerts: 0,
      affected_nodes: 0,
      daily: [
        { date: '2026-12-06', events: 0, alerts: 0 },
        { date: '2026-12-07', events: 0, alerts: 0 },
      ],
      groups: [],
      categories: [],
      actions: [],
    });
    if (path.endsWith('/nodes')) return { nodes: [] };
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    return {};
  });
  try {
    await flush();
    assert.match(empty.container.innerHTML, /За выбранный период событий не обнаружено/);
    assert.match(empty.container.innerHTML, /Попробуйте увеличить период анализа/);
  } finally {
    empty.cleanup();
  }
});

test('Сирена показывает поиск сразу, а экспорт и дополнительные фильтры — по запросу', async () => {
  const h = await harness(async () => ({ nodes: [], events: [], total: 0 }), 'events');
  try {
    await flush();
    const [main, filters] = h.container.innerHTML.split('<details data-panel="filters"');
    assert.match(main, /data-f="q"/);
    assert.match(main, /data-f="severity"/);
    assert.doesNotMatch(main, /data-export=/);
    assert.ok(filters);
    assert.match(filters, /data-export="csv"/);
    assert.match(filters, /data-f="category"/);
  } finally { h.cleanup(); }
});

test('Реагирование: свёрнутый список, группировка, серверные страницы и поиск', async (t) => {
  const calls = [];
  const h = await harness(async path => {
    calls.push(path);
    if (!path.includes('/blocks/page?')) return {};
    const q = new URL(path, 'https://test.local').searchParams;
    const search = q.get('search');
    const page = Number(q.get('page'));
    const blocks = Array.from({ length: search ? 1 : 5 }, (_, i) => ({
      ip: search || `2001:db8::${page * 5 + i}`, server_id: 1, id: i + 1, reason: 'Тест <ssh>',
    }));
    if (!page && !search) blocks.push({ ...blocks[0], id: 6, server_id: 2 });
    return { blocks, active: 1001, total: search ? 1 : 1000, countries: ['DE'], page };
  }, 'response');
  t.after(h.cleanup);
  await flush();
  const html = h.container.innerHTML;
  assert.match(html, /<details data-panel="blocks"\s+class=/);
  assert.match(html, /Активные блокировки IP · 1001/);
  assert.match(html, /Ноды · 2/);
  assert.match(html, /1–5 из 1000/);
  assert.doesNotMatch(calls.join(','), /blocks\?active_only/);
  for (const key of ['rules', 'exclusions', 'settings']) assert.ok(html.includes(`data-panel="${key}"`));
  const results = {};
  h.container.querySelector = selector => selector === '[data-block-results]' ? results : null;
  await h.fireClick({ blockTool: 'next' });
  assert.match(results.innerHTML, /6–10 из 1000/);
  h.searchBlocks('2001:db8::3e8');
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.match(results.innerHTML, /1–1 из 1/);
  assert.match(results.innerHTML, /2001:db8::3e8/);
  assert.match(results.innerHTML, /&lt;ssh&gt;/);
});

test('Снятие: сначала просмотр, затем отдельное подтверждение и частичный результат', async t => {
  const rows = [1, 2].map(id => ({ id, ip: '45.148.10.20', server_id: id, server_name: 'node' + id, expires_at: null, created_at: '2026-01-01' }));
  const sent = [];
  const h = await harness(async (path, init) => {
    if (path.includes('/blocks/page?')) return { blocks: rows, active: 2, total: 1, page: 0, countries: [] };
    if (path.endsWith('/blocks/change')) {
      sent.push(JSON.parse(init.body));
      if (sent.length === 2) throw new Error('нода недоступна');
      return { ok: true };
    }
    return {};
  }, 'response');
  t.after(h.cleanup);
  await flush();
  const click = blockTool => h.fireClick({ blockTool });
  await click('select');
  await click('release');
  assert.match(h.container.innerHTML, /Снять блокировки · 2/);
  assert.equal(sent.length, 0);
  await click('close');
  assert.equal(sent.length, 0);
  await click('release');
  await click('apply');
  assert.deepEqual(sent.map(r => [r.server_id, r.action]), [[1, 'release'], [2, 'release']]);
  assert.match(h.container.innerHTML, /Успешно · 1 из 2/);
  assert.match(h.container.innerHTML, /нода недоступна/);
  assert.match(h.container.innerHTML, /Снять выбранные · 1/);
});

test('Аналитика угроз: карта, выбор страны, тепловая сетка и экранирование имён сетей', async t => {
  const row = { ip: '2001:db8::1', hits: 8, nodes: 1, score: 50, severity: 35, volume: 15, spread: 0,
    country: 'DE', asn: 64500, provider: '<img src=x>' };
  const threats = {
    total: 8, unique: 1, located: 8, identified: 8, sources: [row], nodes: [],
    heat: Array.from({ length: 7 }, () => Array(24).fill(0)),
    countries: [{ code: 'DE', sources: 1, hits: 8, top: [row] }], networks: [],
  };
  threats.heat[1][10] = 8;
  const h = await harness(async path => path.includes('/analytics?') ? analyticsPayload({ threats }) : {});
  t.after(h.cleanup);
  await flush();
  const html = h.container.innerHTML;
  assert.match(html, /<g data-threat-country="DE"/);
  assert.match(html, /50\/100/);
  assert.match(html, /&lt;img src=x&gt;/);
  assert.doesNotMatch(html, /<img src=x>/);
  assert.equal(html.match(/data-heat-cell="/g).length, 168);
  assert.equal(html.match(/data-heat-cell="[^"]+" tabindex="0"/g).length, 1);
  assert.match(html, /Вт · 10:00 UTC · событий 8/);
  await h.fireClick({ threatCountry: 'DE' });
  assert.match(h.container.innerHTML, /Репутация IP · Германия · топ-3/);
  assert.match(h.container.innerHTML, /data-analytics-source="2001:db8::1"/);
  await h.fireClick({ threatCountry: 'DE' });
  assert.match(h.container.innerHTML, /Репутация IP · все страны/);
});

test('Автоматизация SSH: режим виден, подтверждение привязано к версии, откат требует просмотра', async t => {
  const sent = [];
  const rule = { id: 8, revision: 'v1', name: 'Проба <SSH>', server_id: 1, mode: 'simulate', threshold: 10,
    window_min: 5, min_nodes: 1, limit_hour: 3, duration_min: 60, repeat_min: 1440 };
  const h = await harness(async (path, init) => {
    if (path.includes('/blocks/page?')) return { blocks: [], active: 0, page: 0, total: 0, countries: [] };
    if (path.endsWith('/nodes')) return { nodes: [{ server_id: 1, installed: true, name: 'A' }] };
    if (path.endsWith('/automation')) return { rules: [rule], decisions: [{ id: 4, name: rule.name,
      ip: '192.0.2.44', server_id: 1, minutes: 60, hits: 10, outcome: 'blocked', block_id: 42, alert_id: 2 }] };
    if (path.endsWith('/automation/mode')) {
      sent.push(JSON.parse(init.body));
      rule.mode = 'live';
      return { ok: true };
    }
    return {};
  }, 'response');
  t.after(h.cleanup);
  await flush();
  assert.match(h.container.innerHTML, /Автоматизация SSH · включено 0 из 1/);
  assert.match(h.container.innerHTML, /Проба &lt;SSH&gt;/);
  await h.fireClick({ autoTool: 'live:8' });
  assert.deepEqual(sent, [{ id: 8, revision: 'v1', mode: 'live', confirm: true }]);
  assert.match(h.container.innerHTML, /Автоматизация SSH · включено 1 из 1/);
  await h.fireClick({ autoTool: 'undo:4' });
  assert.match(h.container.innerHTML, /Подтвердить снятие/);
  assert.equal(sent.length, 1);
});

test('Центр безопасности: фильтры, предпросмотр без отправки и независимое расписание', async t => {
  const calls = [];
  const h = await harness(async (path, init) => {
    calls.push([path, init]);
    if (path.includes('/security?')) return {
      nodes: [{ server_id: 1, name: '<test>', agent: 'stale', installed: true, score: null, incidents: 1, findings: [] }],
      healthy: 0, incidents: 1, critical: 0, fresh: 0, staleSeconds: 90,
      recommendations: [
        { server_id: 1, title: '<SSH>', fix: 'Вход по ключу', priority: 1 },
        { server_id: 1, title: 'Обновления', fix: 'Проверить обновления', priority: 3 },
      ],
      changes: [{ server_id: 1, title: 'Ключи', changes: ['<admin>'] }],
      timeline: [{ id: 8, server_id: 1, title: '<title>', status: 'open', action: 'created', severity: 'high' }],
      reports: { daily: { text: 'Суточная сводка' }, weekly: { text: 'Отчёт за неделю' } },
      schedules: ['daily','weekly'].map(kind => ({ kind, enabled: 0, hour: 9 })),
    };
    return {};
  }, 'security');
  t.after(h.cleanup);
  await flush();
  assert.match(h.container.innerHTML, /Нет синхронизации/);
  assert.match(h.container.innerHTML, /Нет проверки/);
  assert.match(h.container.innerHTML, /&lt;title&gt;/);
  assert.match(h.container.innerHTML, /data-open-case="8"/);
  assert.match(h.container.innerHTML, /&lt;admin&gt;/);
  assert.match(h.container.innerHTML, /Проверить обновления/);
  await h.fireClick({ priority: '1' });
  assert.match(h.container.innerHTML, /&lt;SSH&gt;/);
  assert.doesNotMatch(h.container.innerHTML, /Проверить обновления/);
  await h.fireClick({ securityNode: '1' });
  await h.fireClick({ securityKind: 'weekly' });
  assert.ok(calls.some(([p]) => p.endsWith('/security?kind=weekly&node=1')));
  await h.fireClick({ securityReport: 'weekly' });
  assert.match(h.container.innerHTML, /Отчёт за неделю/);
  assert.equal(calls.filter(([p]) => p.endsWith('/security/reports')).length, 0);
  await h.fireClick({ reportSave: 'weekly' });
  const [, init] = calls.find(([p]) => p.endsWith('/security/reports'));
  assert.equal(init.method, 'PUT');
  assert.deepEqual(JSON.parse(init.body), { kind: 'weekly', enabled: true, hour: 9 });
});
