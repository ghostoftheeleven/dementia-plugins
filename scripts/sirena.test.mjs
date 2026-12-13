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
    runExclusive: (_, fn) => fn(), getCredentials: s => s, sudo: () => '', shellQuote: String,
    executeCommand(server, cmd, { input }) {
      if (!input) return { code: 0, stdout: '192.0.2.1' };
      const [script, encoded] = input.split('@@DEMENTIA_SIRENA_PAYLOAD@@');
      const payload = encoded && JSON.parse(Buffer.from(encoded, 'base64'));
      calls.push({ server, cmd, script, payload, encoded });
      return { code: 0, stdout: ssh.reply ?? marked('STATUS', status) };
    },
  };
  register({
    db, ssh, router, asyncHandler: fn => fn, transaction: fn => fn(), parseId: Number,
    HttpError: class extends Error { constructor(code, message) { super(message); this.status = code; } },
    getSetting: () => settings, setSetting: (_, value) => { settings = value; },
    registerNodeBadges: noop, registerNodeTeardown: noop, registerUninstallBlocker: noop, scheduleInterval: noop,
  });
  async function request(op, body = {}) {
    const handler = handlers[op === 'settings' ? 'put/settings' : `post/nodes/:id/${op}`];
    let result;
    await handler({ params: { id: '1' }, body }, { json: value => { result = value; } });
    return result;
  }
  return { db, ssh, calls, request, node: () => db.prepare('SELECT * FROM plg_sirena_nodes WHERE server_id=1').get() };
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
  assert.match(cmd, /SIRENA_MODE=configure/);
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
