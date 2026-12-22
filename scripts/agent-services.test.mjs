import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

test('Service workers match the pinned runtime scripts', () => {
  execFileSync(process.execPath, ['scripts/build-services.mjs', '--check'], { cwd: new URL('../', import.meta.url) });
});

const names = { 'adguard-home': 'ADGUARD', 'stalwart-mail': 'STALWART', rustdesk: 'RUSTDESK' };

async function fixture(t, id) {
  const { register, workerScripts } = await import('../plugins/' + id + '/server.mjs');
  const db = new DatabaseSync(':memory:');
  const dir = mkdtempSync(join(tmpdir(), 'services-'));
  t.after(() => { db.close(); rmSync(dir, { recursive: true, force: true }); });
  db.exec(`CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES (1, 'agent', '203.0.113.1', 'online', NULL);`);
  const handlers = {};
  const router = {};
  for (const verb of ['get', 'put', 'post', 'delete', 'patch']) {
    router[verb] = (path, handler) => { handlers[verb + path] = handler; };
  }
  // Exercise the runtime and generated worker together. Replace deployment
  // programs with probes, keeping payload validation and command selection.
  const source = readFileSync(new URL('../plugins/' + id + '/worker.sh', import.meta.url), 'utf8');
  assert.ok(source.includes('SCRIPTS = ' + JSON.stringify(workerScripts)));
  const name = names[id];
  const probe = `set -eu
case "$${name}_MODE" in
  install|update)
    if [ "\${ADGUARD_MODE:-}" = install ]; then
      test -n "$ADGUARD_ACCESS_JSON_B64"
      ! env | grep -q '^ADGUARD_ACCESS_JSON_B64=' || exit 1
    fi
    echo ---DEMENTIA_${name}_OK---
    echo ${Buffer.alloc(32, 7).toString('base64')}
    echo admin_port=8085
    echo webmail_port=8086
    echo web_port=8084
    echo ---END_DEMENTIA_${name}_OK--- ;;
  status)
    echo ---DEMENTIA_${name}_STATUS---
    echo container=running
    echo ---END_DEMENTIA_${name}_STATUS--- ;;
  remove) echo ---DEMENTIA_${name}_REMOVED--- ;;
  *) exit 44 ;;
esac`;
  const worker = join(dir, 'worker.sh');
  const scripts = { DEPLOY_SCRIPT: probe, ADGUARD_API_SCRIPT: 'echo ---DEMENTIA_ADGUARD_API---; echo response_json=[]; echo ---END_DEMENTIA_ADGUARD_API---' };
  writeFileSync(worker, source.replace(/^SCRIPTS = .*$/m, () => 'SCRIPTS = ' + JSON.stringify(scripts)));
  writeFileSync(join(dir, 'docker'), `#!/bin/bash
case "$1" in
  container) echo '[{"Config":{"Labels":{"io.dementia-panel.managed":"stalwart-mail"}}}]' ;;
  exec)
    read -r auth
    test "$auth" = "${Buffer.from('admin:test').toString('base64')}" || exit 1
    grep -q 'x:Domain/query' || exit 1
    echo '{"methodResponses":[["x:Domain/query",{},"0"]]}'
    echo 200 ;;
  *) exit 77 ;;
esac`, { mode: 0o700 });
  const calls = [];
  let sshCalls = 0;
  function run(operation, payload) {
    return spawnSync('/bin/bash', [worker, operation], { input: JSON.stringify(payload), encoding: 'utf8',
      env: { PATH: dir + ':/usr/bin:/bin' } });
  }
  const agent = {
    enabled: () => true,
    async run(server, operation, payload) {
      assert.equal(server.id, 1);
      calls.push({ operation, payload });
      const result = run(operation, payload);
      assert.equal(result.status, 0, result.stderr);
      return { code: 0, stdout: result.stdout, stderr: '' };
    },
  };
  register({ router, db, agent, parseId: Number, asyncHandler: fn => fn, transaction: fn => fn(),
    HttpError: class extends Error { constructor(code, message) { super(message); this.code = code; } },
    live: { notify() {} }, events: { log() {} }, encryptSecret: s => s, decryptSecret: s => s,
    ssh: { runExclusive: (_, fn) => fn(), getCredentials() { sshCalls++; throw Error('SSH forbidden'); } },
  });
  t.after(() => assert.equal(sshCalls, 0));
  return { calls, agent, run, invoke: (verb, path = '', body = {}) =>
    handlers[verb + '/servers/:id' + path]({ params: { id: '1' }, body }, { json() {} }) };
}

for (const id of Object.keys(names)) {
  test(id + ' installs, configures, updates and removes via agent', async t => {
    const { invoke, calls, run } = await fixture(t, id);
    await invoke('post', '', id === 'rustdesk' ? { enable_ws: true } : { mail_domain: 'example.org' });
    const data = calls.find(c => c.operation === 'install').payload;
    assert.equal(run('inspect', data).status, 1);
    assert.equal(run('install', { ...data, env: { PATH: '/tmp' } }).status, 1);
    if (id === 'rustdesk') {
      assert.equal(data.enable_ws, 1);
      assert.equal(run('install', { ...data, relayHost: 'bad;host' }).status, 1);
    }
    if (id === 'adguard-home') {
      assert.ok(data.access.allowed_clients.length);
      await invoke('post', '/rewrites', { domain: 'dns.example.org', answer: '192.0.2.1' });
      assert.ok(calls.some(c => c.operation === 'apply' && c.payload.path === '/control/rewrite/add'));
    }
    if (id === 'stalwart-mail') {
      assert.equal(run('inspect', { mode: 'jmap', auth: 'YTpz', methodCalls: [['x:Account/set', {}, '0']] }).status, 1);
      await invoke('put', '/credentials', { admin_user: 'admin', password: 'test' });
      assert.ok(calls.some(c => c.payload.mode === 'jmap'));
    }
    await invoke('post', id === 'stalwart-mail' ? '' : '/update');
    await invoke('delete');
    assert.deepEqual(calls.map(c => c.operation).filter(op => op !== 'inspect' && op !== 'apply'),
      ['install', 'update', 'remove']);
  });

  test(id + ' never retries agent failure over SSH', async t => {
    const { agent, invoke } = await fixture(t, id);
    agent.run = async () => { throw Error('agent offline'); };
    await assert.rejects(invoke('get', '/status'), /agent offline/);
  });
}
