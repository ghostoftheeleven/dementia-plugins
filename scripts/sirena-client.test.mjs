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
    assert.match(html, /data-analytics-days="1"[^>]*>24 часа/);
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

test('Реагирование: свернутые блокировки, страницы и поиск по всему списку', async (t) => {
  const blocks = Array.from({ length: 1001 }, (_, i) => ({
    ip: `2001:db8::${i.toString(16)}`, server_id: 1, server_name: 'West',
  }));
  blocks.at(-1).server_name = 'East';
  blocks.at(-1).reason = 'Тест <ssh>';
  const h = await harness(async (path) => path.includes('/blocks?') ? { blocks } : {}, 'response');
  t.after(h.cleanup);
  await flush();
  const html = h.container.innerHTML;
  assert.match(html, /<details data-panel="blocks"\s+class=/);
  assert.match(html, /Активные блокировки IP · 1001/);
  assert.equal(html.match(/data-unblock-ip=/g).length, 5);
  assert.match(html, /1–5 из 1001/);
  for (const key of ['rules', 'exclusions', 'settings']) assert.ok(html.includes(`data-panel="${key}"`));
  const results = {};
  h.container.querySelector = (selector) => selector === '[data-block-results]' ? results : null;
  await h.fireClick({ blockStep: '1' });
  assert.match(results.innerHTML, /6–10 из 1001/);
  await h.fireClick({ blockStep: '-1' });
  assert.match(results.innerHTML, /1–5 из 1001/);
  await h.fireClick({ blockStep: '1' });
  for (const term of [' EAST ', 'тест', '2001:DB8::3E8']) {
    h.searchBlocks(term);
    assert.match(results.innerHTML, /1–1 из 1/);
    assert.match(results.innerHTML, /data-unblock-ip="2001:db8::3e8"/);
    assert.match(results.innerHTML, /&lt;ssh&gt;/);
  }
  h.searchBlocks('нет такого адреса');
  assert.match(results.innerHTML, /Ничего не найдено/);
  h.searchBlocks('');
  assert.match(results.innerHTML, /1–5 из 1001/);
});
