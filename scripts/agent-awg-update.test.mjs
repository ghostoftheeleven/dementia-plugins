import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('AWG worker validates image operations, filters diagnostics and preserves rollback markers', t => {
  const root = new URL('../plugins/amneziawg/', import.meta.url);
  const worker = readFileSync(new URL('worker.sh', root), 'utf8');
  const update = readFileSync(new URL('panel/scripts/update-awg.sh', root), 'utf8');
  assert.ok(worker.includes('UPDATE = ' + JSON.stringify(update)));
  const dir = mkdtempSync(join(tmpdir(), 'awg-update-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const image = '---DEMENTIA_IMAGE--- sha256:' + 'a'.repeat(64) + ' sha256:' + 'b'.repeat(64);
  const probe = [
    'set -eu', '[[ "$AWG_CONTAINER" == amnezia-awg && "$AWG_PORT" == 51820 ]]',
    'echo PRIVATE_SECRET', 'echo PRIVATE_ERROR >&2', 'echo "' + image + '"',
    'if [[ "$AWG_MODE" == update ]]; then echo ---DEMENTIA_ROLLED_BACK---; exit 1; fi',
  ].join('\n');
  const file = join(dir, 'worker.sh');
  const stub = worker.replace(/^UPDATE = .*$/m, () => 'UPDATE = ' + JSON.stringify(probe))
    .replace('require(managed(inspect(PANEL_NAME)))', 'require(PANEL_NAME == "amnezia-awg")');
  assert.ok(!stub.includes(JSON.stringify(update)));
  writeFileSync(file, stub);
  function run(data) {
    return spawnSync('/bin/bash', [file, 'update'], {input:JSON.stringify(data), encoding:'utf8'});
  }
  const check = run({mode:'check',port:51820});
  assert.equal(check.status, 0);
  assert.equal(check.stdout, image + '\n');
  assert.equal(check.stderr, '');
  const rollback = run({mode:'update',port:51820});
  assert.equal(rollback.status, 1);
  assert.equal(rollback.stdout, image + '\n---DEMENTIA_ROLLED_BACK---\n');
  assert.equal(rollback.stderr, '');
  for (const data of [{mode:'check',port:51820,command:'test'}, {mode:'check',port:'51820'}, {mode:'other',port:51820}]) {
    const bad = run(data);
    assert.notEqual(bad.status, 0);
    assert.equal(bad.stdout, '');
  }
});

test('agent reconstructs exact port scripts locally and rejects untrusted input', async t => {
  const { buildPortRules, healthScript, installScript, extraPortsRemoveScript, sha256 } =
    await import('../plugins/amneziawg/panel/server/utils/extra-ports.ts');
  const root = new URL('../plugins/amneziawg/', import.meta.url);
  const dir = mkdtempSync(join(tmpdir(), 'awg-ports-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  // Capture the generated script before any invocation of the host tools.
  const worker = readFileSync(new URL('worker.sh', root), 'utf8')
    .replace('require(candidate(inspect(name)))', 'require(name == "amnezia-awg")')
    .replace("    result = subprocess.run(['/bin/sh', '-c', script]", "    print(script, end='')\n    return\n    result = subprocess.run(['/bin/sh', '-c', script]");
  assert.ok(worker.includes("print(script, end='')"));
  const file = join(dir, 'worker.sh');
  writeFileSync(file, worker);
  const data = {mode:'extraPorts', name:'amnezia-awg', port:51820};
  const run = (op, payload) => spawnSync('/bin/bash', [file, op], {input:JSON.stringify(payload), encoding:'utf8'});
  const check = run('inspect', data);
  assert.equal(check.status, 0);
  assert.equal(check.stdout, healthScript(data.name, data.port));
  for (const ports of [[], [443], [53,443], [60001,60000,65535], [53,443,80,65535]]) {
    const rules = buildPortRules(data.name, data.port, ports);
    const apply = run('apply', {...data, ports, rulesHash:sha256(rules)});
    assert.equal(apply.status, 0);
    assert.equal(apply.stdout, ports.length ? installScript(rules) : extraPortsRemoveScript());
  }
  for (const invalid of [{name:'$(id)'},{ports:[true]},{ports:[1,1]},{ports:[1,2,3,4,5]},
    {ports:[51820]},{ports:[65536]},{rulesHash:'wrong'},{script:'test'}]) {
    const payload = {...data, ports:[443], ...invalid};
    payload.rulesHash ??= sha256(buildPortRules(data.name, data.port, payload.ports));
    const bad = run('apply',payload);
    assert.notEqual(bad.status, 0);
    assert.equal(bad.stdout, '');
  }
});
