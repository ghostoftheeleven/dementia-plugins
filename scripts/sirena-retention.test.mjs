import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { register } from '../plugins/sirena/server.mjs';

const noop = () => {};

const { mount } = await import('../plugins/sirena/client.mjs');

function fixture(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES (1,'Alpha','alpha.example.test','online',NULL);
  `);

  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[`${method}${path}`] = fn; };
  }
  const intervals = [];
  let settings;

  register({
    db,
    ssh: {
      runExclusive: (_, fn) => fn(),
      getCredentials: value => value,
      sudo: () => '',
      shellQuote: value => `'${String(value).replace(/'/g, `'\\''`)}'`,
      executeCommand: async () => ({ code: 0, stdout: '' }),
    },
    router,
    asyncHandler: fn => fn,
    transaction: fn => fn(),
    parseId: Number,
    HttpError: class extends Error {
      constructor(code, message) {
        super(message);
        this.status = code;
      }
    },
    getSetting: () => settings,
    setSetting: (_, value) => { settings = value; },
    events: { log: noop },
    live: { notify: noop },
    telegram: { notify: async () => true },
    migration: { isBackgroundPaused: () => false },
    registerNodeBadges: noop,
    registerNodeTeardown: noop,
    registerUninstallBlocker: noop,
    registerMenu: noop,
    registerDashboardWidget: noop,
    scheduleInterval: (fn, ms) => intervals.push({ fn, ms }),
  });

  return {
    db,
    intervals,
    setSettings: value => { settings = JSON.stringify(value); },
    runCleanup: () => intervals[0].fn(),
  };
}

function insertEvent(db, { ts, serverId = 1 }) {
  const info = db.prepare(`
    INSERT INTO plg_sirena_events (server_id, ts, category, event_type, severity, title)
    VALUES (?, ?, 'ssh', 'ssh_failed', 'high', 'Событие')
  `).run(serverId, ts);
  return Number(info.lastInsertRowid);
}

function insertAlert(db, { status = 'open', lastSeen, sampleEventId = null, serverId = 1 }) {
  const stamp = lastSeen || new Date().toISOString();
  const info = db.prepare(`
    INSERT INTO plg_sirena_alerts
      (server_id, rule_id, fingerprint, severity, status, title, sample_event_id, first_seen_at, last_seen_at, updated_at)
    VALUES (?, 'ssh_bruteforce', ?, 'high', ?, 'Инцидент', ?, ?, ?, ?)
  `).run(serverId, `fp:${Math.random()}`, status, sampleEventId, stamp, stamp, stamp);
  return Number(info.lastInsertRowid);
}

function link(db, alertId, eventId) {
  db.prepare('INSERT INTO plg_sirena_alert_events (alert_id, event_id) VALUES (?, ?)').run(alertId, eventId);
}

const eventExists = (db, id) => Boolean(db.prepare('SELECT 1 FROM plg_sirena_events WHERE id = ?').get(id));

test('retention по возрасту сохраняет события активных инцидентов и удаляет события закрытых', async t => {
  const { db, runCleanup } = fixture(t);
  const now = Date.now();
  const oldTs = new Date(now - 20 * 86400 * 1000).toISOString();
  const recentTs = new Date(now).toISOString();

  const evUnlinked = insertEvent(db, { ts: oldTs });
  const evOpenLinked = insertEvent(db, { ts: oldTs });
  const evOpenSample = insertEvent(db, { ts: oldTs });
  const evClosedLinked = insertEvent(db, { ts: oldTs });
  const evClosedSample = insertEvent(db, { ts: oldTs });
  const evShared = insertEvent(db, { ts: oldTs });
  const evRecent = insertEvent(db, { ts: recentTs });

  const openAlert = insertAlert(db, { status: 'open', lastSeen: recentTs, sampleEventId: evOpenSample });
  link(db, openAlert, evOpenLinked);
  link(db, openAlert, evShared);
  const closedAlert = insertAlert(db, { status: 'resolved', lastSeen: recentTs, sampleEventId: evClosedSample });
  link(db, closedAlert, evClosedLinked);
  link(db, closedAlert, evShared);

  await runCleanup();

  assert.equal(eventExists(db, evUnlinked), false, 'старое несвязанное событие удалено');
  assert.equal(eventExists(db, evOpenLinked), true, 'событие открытого инцидента сохранено');
  assert.equal(eventExists(db, evOpenSample), true, 'sample-событие открытого инцидента сохранено');
  assert.equal(eventExists(db, evShared), true, 'событие, связанное и с открытым, и с закрытым инцидентом, сохранено');
  assert.equal(eventExists(db, evClosedLinked), false, 'событие закрытого инцидента удалено');
  assert.equal(eventExists(db, evClosedSample), false, 'sample-событие закрытого инцидента удалено');
  assert.equal(eventExists(db, evRecent), true, 'свежее событие сохранено');

  assert.equal(
    Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alert_events WHERE alert_id = ?').get(openAlert).c),
    2,
    'связи открытого инцидента сохранены',
  );
  assert.equal(
    Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alert_events WHERE alert_id = ?').get(closedAlert).c),
    1,
    'у закрытого инцидента осталась только связь с сохранённым событием',
  );
  assert.equal(
    db.prepare('SELECT 1 FROM plg_sirena_alert_events WHERE alert_id = ? AND event_id = ?').get(closedAlert, evShared) !== undefined,
    true,
    'связь с живым событием сохранена',
  );
  assert.equal(
    db.prepare('SELECT 1 FROM plg_sirena_alert_events WHERE alert_id = ? AND event_id = ?').get(closedAlert, evClosedLinked),
    undefined,
    'связь с удалённым событием очищена',
  );
  assert.ok(db.prepare('SELECT 1 FROM plg_sirena_alerts WHERE id = ?').get(closedAlert), 'сам закрытый инцидент не затронут event-ретеншеном');
});

test('retention по возрасту удаляет события инцидента, удалённого чисткой инцидентов', async t => {
  const { db, runCleanup } = fixture(t);
  const now = Date.now();
  const oldTs = new Date(now - 20 * 86400 * 1000).toISOString();

  const ev = insertEvent(db, { ts: oldTs });
  const closedAlert = insertAlert(db, { status: 'resolved', lastSeen: oldTs });
  link(db, closedAlert, ev);

  await runCleanup();

  assert.equal(db.prepare('SELECT 1 FROM plg_sirena_alerts WHERE id = ?').get(closedAlert), undefined, 'старый закрытый инцидент удалён');
  assert.equal(eventExists(db, ev), false, 'его событие тоже удалено');
  assert.equal(Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alert_events').get().c), 0, 'связи не осиротели');
});

test('мягкий лимит max_events не удаляет события активных инцидентов, даже если они самые старые', async t => {
  const { db, runCleanup, setSettings } = fixture(t);
  setSettings({ retention_days: 90, max_events: 5000 });
  const ts = new Date().toISOString();

  const p1 = insertEvent(db, { ts });
  const p2 = insertEvent(db, { ts });
  const p3 = insertEvent(db, { ts });
  const openAlert = insertAlert(db, { status: 'open', lastSeen: ts, sampleEventId: p3 });
  link(db, openAlert, p1);
  link(db, openAlert, p2);

  const unlinked = [];
  db.exec('BEGIN');
  for (let i = 0; i < 5010; i++) unlinked.push(insertEvent(db, { ts }));
  db.exec('COMMIT');

  assert.equal(Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events').get().c), 5013);
  await runCleanup();

  const total = Number(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events').get().c);
  assert.equal(total, 5000, 'удалено ровно excess событий');
  assert.equal(eventExists(db, p1), true, 'самое старое связанное событие сохранено');
  assert.equal(eventExists(db, p2), true, 'связанное событие сохранено');
  assert.equal(eventExists(db, p3), true, 'sample-событие сохранено');
  const survivors = unlinked.filter(id => eventExists(db, id)).length;
  assert.equal(survivors, 5010 - 13, 'удалены только несвязанные события');
});

// ---------- Клиент ----------

async function flush() {
  await new Promise((resolve) => setTimeout(resolve, 25));
}

async function harness(api, section = 'events') {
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

  return { container, fireClick, cleanup };
}

function eventsApi(eventsPayload = { events: [], total: 0 }) {
  return async (path) => {
    if (path.includes('/events?')) return eventsPayload;
    if (path.endsWith('/nodes')) return { nodes: [] };
    if (path.includes('/alerts?')) return { alerts: [], total: 0 };
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    return {};
  };
}

test('События инцидента: пустая лента без фильтров — «Связанные события больше не доступны»', async () => {
  const h = await harness(eventsApi(), 'events');
  try {
    await flush();
    await h.fireClick({ alertEvents: '5', alertServer: '1', alertIp: '192.0.2.1' });
    const html = h.container.innerHTML;
    assert.match(html, /Связанные события больше не доступны/);
    assert.doesNotMatch(html, /События не найдены — измените фильтры/);
  } finally {
    h.cleanup();
  }
});

test('События инцидента: пустая лента с фильтрами — «События не найдены — измените фильтры»', async () => {
  const h = await harness(eventsApi(), 'events');
  try {
    await flush();
    await h.fireClick({ alertEvents: '5', alertServer: '1', alertIp: '198.51.100.7' });
    await h.fireClick({ eventsNext: '' });
    const html = h.container.innerHTML;
    assert.match(html, /События не найдены — измените фильтры/);
    assert.doesNotMatch(html, /Связанные события больше не доступны/);
  } finally {
    h.cleanup();
  }
});

test('Инциденты: карточка показывает «Срабатываний» и «Связанных событий»', async () => {
  const api = async (path) => {
    if (path.includes('/alerts?')) {
      return {
        total: 1,
        counts: { open: 1, ack: 0, investigating: 0, contained: 0, resolved: 0, false_positive: 0 },
        alerts: [{
          id: 7,
          server_id: 1,
          severity: 'high',
          status: 'open',
          title: 'Перебор SSH',
          src_ip: '198.51.100.9',
          event_count: 42,
          linked_events_count: 3,
          first_seen_at: '2026-01-01T00:00:00.000Z',
          last_seen_at: '2026-01-02T00:00:00.000Z',
        }],
      };
    }
    if (path.endsWith('/nodes')) return { nodes: [{ server_id: 1, name: 'Alpha' }] };
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    return {};
  };
  const h = await harness(api, 'alerts');
  try {
    await flush();
    const html = h.container.innerHTML;
    assert.match(html, /Срабатываний: <span[^>]*>42<\/span>/);
    assert.match(html, /Связанных событий: <span[^>]*>3<\/span>/);
    assert.doesNotMatch(html, />Событий: </);
  } finally {
    h.cleanup();
  }
});

test('срок и лимит не удаляют активные инциденты и их события', async t => {
  const { db, runCleanup } = fixture(t);
  const ts = new Date(Date.now() - 29 * 86400000).toISOString();
  for (const status of ['open', 'ack', 'investigating', 'contained']) {
    const event = insertEvent(db, { ts });
    link(db, insertAlert(db, { status, lastSeen: ts, sampleEventId: event }), event);
  }
  for (let i = 0; i < 1001; i++) {
    insertAlert(db, {});
    insertAlert(db, { status: 'resolved' });
  }
  await runCleanup();
  const count = where => db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alerts WHERE ' + where).get().c;
  assert.equal(count("status = 'resolved'"), 1000);
  assert.equal(count("status <> 'resolved'"), 1005);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_alert_events').get().c, 4);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM plg_sirena_events').get().c, 4);
});
