import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { register } from '../plugins/sirena/server.mjs';

const noop = () => {};
const marked = (kind, data) =>
  `---DEMENTIA_SIRENA_${kind}---\n${JSON.stringify(data)}\n---END_DEMENTIA_SIRENA_${kind}---`;
const status = { running: true, auditd_mode: 'fallback', agent_version: '1.1.4', firewall_backend: 'none' };

function fixture(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE servers(id INTEGER, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES (1,'local','localhost','online',NULL);
  `);
  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[method + path] = fn; };
  }
  let settings;
  const calls = [];
  const ssh = {
    runExclusive: (_, fn) => fn(), getCredentials: s => s, sudo: () => '', shellQuote: v => `'${String(v).replace(/'/g, `'\\''`)}'`,
    executeCommand(server, cmd, { input }) {
      if (!input) return { code: 0, stdout: '192.0.2.1' };
      const [script, encoded] = input.split('@@DEMENTIA_SIRENA_PAYLOAD@@');
      const payload = encoded && JSON.parse(Buffer.from(encoded, 'base64'));
      calls.push({ server, cmd, script, payload, encoded });
      if (/SIRENA_MODE='?block'?/.test(cmd)) {
        if (ssh.blockReply !== undefined) return { code: 0, stdout: ssh.blockReply };
        const ips = (cmd.match(/SIRENA_TARGET_IP='([^']*)'/)?.[1] || '').split(' ').filter(Boolean);
        return { code: 0, stdout: ips.map(ip => `BLOCKED:iptables:${ip}`).join('\n') };
      }
      return { code: 0, stdout: ssh.reply ?? marked('STATUS', status) };
    },
  };
  register({
    db, ssh, router, asyncHandler: fn => fn, transaction: fn => fn(), parseId: Number,
    HttpError: class extends Error { constructor(code, message) { super(message); this.status = code; } },
    getSetting: () => settings, setSetting: (_, value) => { settings = value; },
    registerNodeBadges: noop, registerNodeTeardown: noop, registerUninstallBlocker: noop, scheduleInterval: noop,
    migration: { isBackgroundPaused: () => false },
  });
  async function request(op, body = {}) {
    const handler = handlers[op === 'settings' ? 'put/settings' : `post/nodes/:id/${op}`];
    let result;
    await handler({ params: { id: '1' }, body }, { json: value => { result = value; } });
    return result;
  }
  async function api(method, path, body = {}, user = { username: 'operator', role: 'admin' }) {
    const handler = handlers[method + path];
    assert.ok(handler, `no handler for ${method}${path}`);
    let result;
    await handler({ params: {}, query: {}, body, user }, { json: value => { result = value; } });
    return result;
  }
  return { db, ssh, calls, request, api, node: () => db.prepare('SELECT * FROM plg_sirena_nodes WHERE server_id=1').get() };
}

function insertAlert(db, ip, overrides = {}) {
  const ts = '2026-01-01T00:00:00.000Z';
  const info = db.prepare(`
    INSERT INTO plg_sirena_alerts (server_id, rule_id, fingerprint, severity, status, title, src_ip, first_seen_at, last_seen_at, updated_at)
    VALUES (?, 'ssh_bruteforce', ?, 'high', ?, ?, ?, ?, ?, ?)
  `).run(overrides.server_id ?? 1, `fp:${ip}`, overrides.status || 'open', overrides.title || `Перебор с ${ip}`, ip,
    overrides.first_seen_at || ts, ts, overrides.updated_at || ts);
  return Number(info.lastInsertRowid);
}

async function runSteps(api, token, first = {}) {
  let step;
  let initial = true;
  do {
    step = await api('post', '/response/ssh-step', { token, ...(initial ? first : {}) });
    initial = false;
  } while (step.remaining > 0);
  return step;
}

test('Обновление сохраняет курсор, удаление и новая установка начинают журнал заново', async t => {
  const { db, request, node, ssh } = fixture(t);
  await request('install');
  db.exec('UPDATE plg_sirena_nodes SET last_cursor=427');
  await request('install');
  assert.equal(node().last_cursor, 427);
  await request('remove');
  assert.equal(node().last_cursor, 0);
  db.exec('UPDATE plg_sirena_nodes SET last_cursor=427'); // запись от старой версии
  await request('install');
  assert.equal(node().last_cursor, 0);
  ssh.reply = marked('PULL', { ...status, cursor: 1, events: [{ id: 1 }] });
  assert.equal((await request('sync')).pulled, 1);
  assert.equal(node().last_cursor, 1);
});

test('Повреждённый ответ не подтверждает установку или синхронизацию', async t => {
  const { request, node, ssh, db } = fixture(t);
  ssh.reply = '';
  await assert.rejects(request('install'), { status: 502 });
  assert.equal(node(), undefined);
  ssh.reply = marked('STATUS', status);
  await request('install');
  db.exec("UPDATE plg_sirena_nodes SET last_sync_at='previous', last_cursor=12");
  for (const reply of ['', marked('PULL', {}), marked('PULL', { ...status, events: [], cursor: 13 }),
    marked('PULL', { ...status, events: [null], cursor: 12 })]) {
    ssh.reply = reply;
    await assert.rejects(request('sync'), { status: 502 });
    assert.equal(node().last_sync_at, 'previous');
    assert.equal(node().last_cursor, 12);
    assert.equal(node().status, 'error');
    assert.ok(node().last_error);
  }
  ssh.reply = marked('PULL', { ...status, running: false, events: [], cursor: 12 });
  await request('sync');
  assert.equal(node().status, 'stopped');
  assert.equal(node().last_error, null);
});

test('Конфигурация сохраняет модули, пропускает партнёров и сообщает об ошибках', async t => {
  const { request, calls, ssh, db } = fixture(t);
  await request('install', { modules: { docker: false } });
  db.exec(`
    INSERT INTO servers VALUES(2,'partner','','',9);
    INSERT INTO plg_sirena_nodes(server_id, installed) VALUES(2,1);
  `);
  const changes = { port_scan_threshold: 42, ssh_bruteforce_threshold: 12,
    ignore_panel_ssh: false, allowlist_ips: ['192.0.2.2'] };
  assert.deepEqual((await request('settings', changes)).failed_nodes, []);
  assert.equal(calls.length, 2);
  const { script, encoded, payload, cmd } = calls.at(-1);
  assert.match(cmd, /SIRENA_MODE='?configure'?/);
  assert.equal(payload.config.modules.docker, false);
  assert.deepEqual(payload.config, { ...changes, modules: calls[0].payload.config.modules });
  execFileSync('bash', ['-n'], { input: script });
  // Run only the configuration/status fragment with a fake service and a temporary config.
  const fragment = script.slice(script.indexOf('print_status()'), script.indexOf('if [ "$MODE" = "install" ]'));
  const output = execFileSync('bash', ['-se'], { encoding: 'utf8', env: { PATH: process.env.PATH, SIRENA_PAYLOAD_B64: encoded },
    input: `MODE=configure
CONFIG_FILE=$(mktemp)
trap 'rm -f "$CONFIG_FILE"' EXIT
echo '{}' > "$CONFIG_FILE"
EVENTS_FILE=/dev/null
STATUS_START=---DEMENTIA_SIRENA_STATUS---
STATUS_END=---END_DEMENTIA_SIRENA_STATUS---
systemctl() { if [ "$1" = restart ]; then cat "$CONFIG_FILE"; echo; fi; }
read_meta() { echo "$2"; }
detect_fw_backend() { echo none; }
${fragment}` });
  const [config, reply] = output.split('---DEMENTIA_SIRENA_STATUS---');
  assert.deepEqual(JSON.parse(config), payload.config);
  assert.equal(JSON.parse(reply.split('---END_DEMENTIA_SIRENA_STATUS---')[0]).running, true);
  ssh.reply = '';
  assert.deepEqual((await request('settings', changes)).failed_nodes, ['local']);
});

test('Агент восстанавливает ID из обоих журналов после аварийного завершения', async t => {
  const { request, calls } = fixture(t);
  await request('install');
  execFileSync('python3', ['-c', `
import sys, tempfile
from pathlib import Path
ns = {'__name__': 'test'}
exec(sys.stdin.read(), ns)
with tempfile.TemporaryDirectory() as tmp:
    for name in ('STATE_PATH', 'EVENTS_PATH', 'EVENTS_ROTATED'):
        ns[name] = str(Path(tmp) / name)
    Writer = ns['EventWriter']
    writer = Writer()
    for i in range(12):
        writer.emit({'title': 'test'})
    events = Path(ns['EVENTS_PATH'])
    with events.open('ab') as f:
        f.write(b'{"id":')
    Writer().emit({})
    assert ns['json'].loads(events.read_text().splitlines()[-1])['id'] == 13
    events.rename(ns['EVENTS_ROTATED'])
    Writer().emit({})
    assert ns['json'].loads(events.read_text())['id'] == 14
`], { input: calls[0].payload.agent });
});

test('Массовое реагирование блокирует IP с подтверждением и закрывает инциденты', async t => {
  const { db, api } = fixture(t);
  db.exec('INSERT INTO plg_sirena_nodes(server_id, installed) VALUES(1,1)');
  const a1 = insertAlert(db, '45.148.10.20');
  const a2 = insertAlert(db, '91.204.15.22');
  db.exec(`INSERT INTO plg_sirena_blocks(server_id, ip, expires_at, created_at, active) VALUES(1, '91.204.15.22', NULL, '2026-01-01', 1)`);

  const preview = await api('post', '/response/ssh-preview', { all_open: true });
  assert.equal(preview.alerts, 2);
  assert.equal(preview.ips, 2);
  assert.equal(preview.total, 2);
  assert.equal(preview.existing, 1);
  assert.deepEqual(preview.skipped, []);

  const done = await runSteps(api, preview.token, { duration_min: 1440, resolve: true, resolve_existing: true });
  assert.equal(done.blocked, 1);
  assert.equal(done.existing, 1);
  assert.equal(done.resolved, 2);
  assert.deepEqual(done.review, []);

  const closed = db.prepare("SELECT COUNT(*) c FROM plg_sirena_alerts WHERE status = 'resolved'").get().c;
  assert.equal(closed, 2);
  // Постоянная блокировка не укорачивается до 24 часов
  assert.equal(db.prepare("SELECT expires_at FROM plg_sirena_blocks WHERE ip = '91.204.15.22'").get().expires_at, null);
  const temp = db.prepare("SELECT expires_at, backend FROM plg_sirena_blocks WHERE ip = '45.148.10.20'").get();
  assert.ok(Date.parse(temp.expires_at) > Date.now() + 23 * 3600 * 1000);
  assert.equal(temp.backend, 'iptables');
  // В истории инцидента зафиксировано реагирование
  const history = db.prepare('SELECT * FROM plg_sirena_responses WHERE alert_id = ?').all(a1);
  assert.equal(history.length, 1);
  assert.equal(history[0].actor, 'operator');
  assert.match(history[0].action, /закрыт/);
  assert.ok(db.prepare('SELECT 1 FROM plg_sirena_responses WHERE alert_id = ?').get(a2));
});

test('Инцидент с успешным входом SSH остаётся на ручной проверке', async t => {
  const { db, api } = fixture(t);
  db.exec('INSERT INTO plg_sirena_nodes(server_id, installed) VALUES(1,1)');
  insertAlert(db, '45.148.10.20');
  const compromised = insertAlert(db, '91.204.15.22');
  db.prepare(`INSERT INTO plg_sirena_events (server_id, ts, category, event_type, severity, title, src_ip)
    VALUES (1, '2026-01-01T00:05:00.000Z', 'ssh', 'ssh_login', 'medium', 'Вход', '91.204.15.22')`).run();

  const preview = await api('post', '/response/ssh-preview', { all_open: true });
  assert.equal(preview.skipped.length, 1);
  assert.match(preview.skipped[0].reason, /успешный вход/);
  assert.equal(preview.total, 1);

  const done = await runSteps(api, preview.token, { duration_min: 1440 });
  assert.equal(done.resolved, 1);
  assert.equal(done.review.length, 1);
  assert.equal(done.review[0].id, compromised);
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id = ?').get(compromised).status, 'open');
  assert.equal(db.prepare("SELECT active FROM plg_sirena_blocks WHERE ip = '91.204.15.22'").get(), undefined);
});

test('Без подтверждения ноды инцидент не закрывается, повтор достаёт только ошибки', async t => {
  const { db, api, ssh } = fixture(t);
  db.exec('INSERT INTO plg_sirena_nodes(server_id, installed) VALUES(1,1)');
  insertAlert(db, '45.148.10.20');
  insertAlert(db, '91.204.15.22');

  ssh.blockReply = '';
  const preview = await api('post', '/response/ssh-preview', { all_open: true });
  const failed = await runSteps(api, preview.token, { duration_min: 1440 });
  assert.equal(failed.failed, 2);
  assert.equal(failed.resolved, 0);
  assert.equal(failed.errors.length, 2);
  assert.equal(db.prepare("SELECT COUNT(*) c FROM plg_sirena_alerts WHERE status = 'open'").get().c, 2);
  assert.equal(db.prepare('SELECT COUNT(*) c FROM plg_sirena_blocks').get().c, 0);

  delete ssh.blockReply;
  const step = await api('post', '/response/ssh-step', { token: preview.token, retry: true });
  assert.equal(step.remaining, 0);
  assert.equal(step.blocked, 2);
  assert.equal(step.resolved, 2);
  assert.equal(db.prepare("SELECT COUNT(*) c FROM plg_sirena_alerts WHERE status = 'resolved'").get().c, 2);
});

test('IP из белого списка не блокируется, инцидент остаётся открытым', async t => {
  const { db, api, request } = fixture(t);
  db.exec('INSERT INTO plg_sirena_nodes(server_id, installed) VALUES(1,1)');
  insertAlert(db, '45.148.10.20');
  await request('settings', { allowlist_ips: ['45.148.10.20'] });

  const preview = await api('post', '/response/ssh-preview', { all_open: true });
  assert.equal(preview.total, 0);
  assert.equal(preview.skipped.length, 1);
  const done = await runSteps(api, preview.token, { duration_min: 1440 });
  assert.equal(done.resolved, 0);
  assert.equal(done.review.length, 1);
  assert.equal(db.prepare('SELECT COUNT(*) c FROM plg_sirena_blocks').get().c, 0);
});

test('Закрытие по выбору оператора и массовое закрытие выбранных без реагирования', async t => {
  const { db, api } = fixture(t);
  db.exec('INSERT INTO plg_sirena_nodes(server_id, installed) VALUES(1,1)');
  insertAlert(db, '45.148.10.20');
  const a2 = insertAlert(db, '91.204.15.22');

  const preview = await api('post', '/response/ssh-preview', { ids: [a2] });
  assert.equal(preview.alerts, 1);
  const done = await runSteps(api, preview.token, { duration_min: 0, resolve: false });
  assert.equal(done.blocked, 1);
  assert.equal(done.resolved, 0);
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id = ?').get(a2).status, 'open');
  assert.equal(db.prepare("SELECT expires_at FROM plg_sirena_blocks WHERE ip = '91.204.15.22'").get().expires_at, null);

  const res = await api('post', '/alerts/bulk-status', { ids: [a2], status: 'resolved' });
  assert.equal(res.updated, 1);
  assert.equal(db.prepare('SELECT status FROM plg_sirena_alerts WHERE id = ?').get(a2).status, 'resolved');
});

test('Клиент: сводка, предпросмотр, пошаговое выполнение и итоговый отчёт', async () => {
  const listeners = { c: {}, d: {} };
  const addL = (scope) => (type, fn) => { (listeners[scope][type] ||= []).push(fn); };
  const container = { innerHTML: '', addEventListener: addL('c'), removeEventListener: () => {}, querySelector: () => null, contains: () => true };
  globalThis.document = { addEventListener: addL('d'), removeEventListener: () => {} };
  globalThis.HTMLElement = class {};

  const sshAlerts = [
    { id: 1, server_id: 1, server_name: 'DE-1', rule_id: 'ssh_bruteforce', severity: 'high', status: 'open',
      title: 'Перебор SSH с 45.1.1.1', src_ip: '45.1.1.1', first_seen_at: '2026-01-01', last_seen_at: '2026-01-01', event_count: 42,
      responses: [{ actor: 'op', action: 'Блокировка подтверждена. Инцидент закрыт.', created_at: '2026-01-01' }] },
    { id: 2, server_id: 1, server_name: 'DE-1', rule_id: 'ssh_bruteforce', severity: 'high', status: 'open',
      title: 'Перебор SSH с 46.2.2.2', src_ip: '46.2.2.2', first_seen_at: '2026-01-01', last_seen_at: '2026-01-01', event_count: 9, responses: [] },
  ];
  let stepCalls = 0;
  const api = async (path) => {
    if (path.includes('/alerts?')) {
      return { alerts: sshAlerts, total: 2, counts: { open: 2, ack: 0, resolved: 0 }, ssh_summary: { alerts: 2, ips: 2, nodes: 1 } };
    }
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    if (path.endsWith('/response/ssh-preview')) {
      return { token: 'tok', alerts: 2, ips: 2, nodes: 1, total: 2, existing: 0,
        skipped: [{ id: 9, ip: '1.1.1.1', reason: 'успешный вход' }], ids: [1, 2] };
    }
    if (path.endsWith('/response/ssh-step')) {
      stepCalls++;
      if (stepCalls === 1) return { remaining: 1, total: 2, blocked: 1, existing: 0, failed: 0, resolved: 0, errors: [] };
      return { remaining: 0, total: 2, blocked: 2, existing: 0, failed: 0, resolved: 2, review: [], errors: [] };
    }
    return {};
  };
  const ctx = { pluginId: 'sirena', section: 'alerts', readOnly: false, apiFetch: api, toast: () => {}, confirm: async () => true };
  const { mount } = await import('../plugins/sirena/client.mjs');
  const dispose = mount(container, ctx);
  await new Promise(r => setTimeout(r, 60));

  const fireClick = async (attrs) => {
    const el = {
      dataset: attrs,
      hasAttribute: (a) => Object.keys(attrs).some(k => 'data-' + k.replace(/[A-Z]/g, c => '-' + c.toLowerCase()) === a),
    };
    for (const fn of listeners.c.click || []) await fn({ target: { closest: () => el } });
  };

  try {
    assert.match(container.innerHTML, /data-respond-all-ssh/);
    assert.match(container.innerHTML, /data-alert-respond/);
    assert.equal((container.innerHTML.match(/data-alert-select/g) || []).length, 2);
    assert.match(container.innerHTML, /Блокировка подтверждена/);

    await fireClick({ respondAllSsh: '' });
    await new Promise(r => setTimeout(r, 60));
    assert.match(container.innerHTML, /Реагировать и закрыть/);
    assert.match(container.innerHTML, /ручную проверку/);
    assert.match(container.innerHTML, /data-mr-duration="1440" class="[^"]*bg-brand/);
    assert.match(container.innerHTML, /Только на затронутых нодах/);

    await fireClick({ mrSubmit: '' });
    await new Promise(r => setTimeout(r, 250));
    assert.match(container.innerHTML, /Реагирование завершено/);
    assert.match(container.innerHTML, /Инцидентов закрыто/);
    assert.equal(stepCalls, 2);
  } finally {
    dispose();
  }
});

test('Клиент: автообновление событий сохраняет текст, фокус и позицию курсора в фильтре', async () => {
  const listeners = { c: {}, d: {} };
  const addL = (scope) => (type, fn) => { (listeners[scope][type] ||= []).push(fn); };
  const originalDocument = globalThis.document;
  const originalHTMLElement = globalThis.HTMLElement;
  const originalSetInterval = globalThis.setInterval;
  const originalClearInterval = globalThis.clearInterval;
  const intervals = [];

  class FakeInput {
    constructor(owner, key, generation) {
      this.owner = owner;
      this.dataset = { f: key };
      this.generation = generation;
      this.tagName = 'INPUT';
      this.value = '';
      this.selectionStart = 0;
      this.selectionEnd = 0;
    }
    hasAttribute(name) { return name === 'data-f'; }
    focus() { document.activeElement = this; }
    setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end; }
  }

  const container = {
    _innerHTML: '',
    generation: 0,
    nodes: new Map(),
    addEventListener: addL('c'),
    removeEventListener: () => {},
    querySelectorAll: () => [],
    get innerHTML() { return this._innerHTML; },
    set innerHTML(html) {
      this._innerHTML = String(html);
      this.generation += 1;
      this.nodes.clear();
      if (document.activeElement?.owner === this) document.activeElement = null;
    },
    querySelector(selector) {
      const match = String(selector).match(/^\[data-f="([^"]+)"\]$/);
      if (!match) return null;
      const key = match[1];
      if (!this.nodes.has(key)) {
        const input = new FakeInput(this, key, this.generation);
        const valueMatch = this._innerHTML.match(new RegExp(`<input data-f="${key}" value="([^"]*)"`));
        if (valueMatch) input.value = valueMatch[1];
        this.nodes.set(key, input);
      }
      return this.nodes.get(key);
    },
    contains(el) {
      return el?.owner === this && el.generation === this.generation;
    },
  };

  globalThis.document = { activeElement: null, addEventListener: addL('d'), removeEventListener: () => {} };
  globalThis.HTMLElement = class {};
  globalThis.setInterval = (fn, ms) => {
    intervals.push({ fn, ms });
    return intervals.length;
  };
  globalThis.clearInterval = () => {};

  const api = async (path) => {
    if (path.includes('/events?')) return { events: [], total: 0 };
    if (path.endsWith('/nodes')) return { nodes: [] };
    if (path.endsWith('/blocks?active_only=1')) return { blocks: [] };
    return {};
  };

  const { mount } = await import('../plugins/sirena/client.mjs');
  const dispose = mount(container, { pluginId: 'sirena', section: 'events', readOnly: false, apiFetch: api, toast: () => {} });

  try {
    await new Promise((resolve) => setTimeout(resolve, 50));
    const input = container.querySelector('[data-f="q"]');
    assert.ok(input);
    input.focus();
    input.value = 'partial command';
    input.setSelectionRange(7, 7);

    assert.equal(intervals.length, 1);
    intervals[0].fn();
    await new Promise((resolve) => setTimeout(resolve, 50));

    const active = document.activeElement;
    assert.equal(active, container.querySelector('[data-f="q"]'));
    assert.equal(active?.value, 'partial command');
    assert.equal(active?.selectionStart, 7);
    assert.equal(active?.selectionEnd, 7);
  } finally {
    dispose();
    if (originalDocument === undefined) delete globalThis.document;
    else globalThis.document = originalDocument;
    if (originalHTMLElement === undefined) delete globalThis.HTMLElement;
    else globalThis.HTMLElement = originalHTMLElement;
    globalThis.setInterval = originalSetInterval;
    globalThis.clearInterval = originalClearInterval;
  }
});
