import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const catalog = JSON.parse(readFileSync(new URL('../catalog.json', import.meta.url)));
for (const { id, docker } of catalog.plugins.filter(p => p.kind === 'docker-service')) {
  test(id + ': pinned image, custom port, update rollback and ownership', t => {
    const dir = mkdtempSync(join(tmpdir(), 'velafall-docker-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    writeFileSync(join(dir, 'docker'), `#!/bin/bash
set -eu
echo "$*" >> calls
case $1 in
 container)
   file=active
   if [[ "$3" == *-previous ]]; then file=previous; fi
   [[ -f "$file" ]] || { echo "No such container" >&2; exit 1; }
   cat "$file" ;;
 pull|restart) exit 0 ;;
 stop) sed 's/"running"/"exited"/' previous >tmp && mv tmp previous ;;
 start) sed 's/"exited"/"running"/' active >tmp && mv tmp active ;;
 run)
   [[ "$FAIL" != 1 ]] || exit 1
   echo '[{"Id":"cid-'$$'","Config":{"Labels":{"dementia.managed":"1","dementia.plugin":"${id}"}},"State":{"Status":"running"}}]' >active ;;
 rename) if [[ "$2" == *-previous ]]; then mv previous active; else mv active previous; fi ;;
 rm)
   if [[ "$2" == "-f" ]]; then
     grep -Fq "\\"Id\\":\\"$3\\"" active && rm active
   else
     [[ "$FAIL" != cleanup ]] || exit 1
     grep -Fq "\\"Id\\":\\"$2\\"" previous && rm previous
   fi ;;
 logs) echo ok ;;
 *) exit 2 ;;
esac`, { mode: 0o700 });
    function task(op, payload, fail = false) {
      return spawnSync('/bin/bash', [new URL('../plugins/' + id + '/worker.sh', import.meta.url).pathname, op], {
        cwd: dir, encoding: 'utf8', input: JSON.stringify(payload),
        env: { PATH: dir + ':/usr/bin:/bin', FAIL: fail === true ? '1' : fail || '' },
      });
    }
    const settings = { image: docker.image, port: 18080 };
    assert.notEqual(task('install', { ...settings, image: 'untrusted' }).status, 0);
    assert.notEqual(task('install', { ...settings, port: 80 }).status, 0);
    assert.notEqual(task('apply', { ...settings, command: 'invalid' }).status, 0);
    assert.equal(task('install', settings).status, 0);
    assert.equal(task('apply', { ...settings, port: 18081 }).status, 0);
    assert.equal(task('update', settings).status, 0);
    assert.notEqual(task('update', settings, true).status, 0);
    assert.equal(task('inspect', {}).stdout.trim(), 'running');
    const cleanup = task('apply', { ...settings, port: 18082 }, 'cleanup');
    assert.equal(cleanup.status, 0);
    assert.equal(cleanup.stdout.trim(), 'cleanup-pending');
    assert.equal(task('inspect', {}).stdout.trim(), 'running');
    const previous = join(dir, 'previous');
    const own = JSON.parse(readFileSync(previous, 'utf8'));
    assert.equal(own[0].State.Status, 'exited');
    writeFileSync(previous, '[{"Id":"other","Config":{"Labels":{"dementia.managed":"1","dementia.plugin":"other"}},"State":{"Status":"exited"}}]');
    assert.notEqual(task('update', settings).status, 0);
    assert.notEqual(task('remove', {}).status, 0);
    assert.match(readFileSync(previous, 'utf8'), /other/);
    assert.equal(task('inspect', {}).stdout.trim(), 'running');
    const running = structuredClone(own);
    running[0].State.Status = 'running';
    writeFileSync(previous, JSON.stringify(running));
    assert.notEqual(task('remove', {}).status, 0);
    assert.equal(task('inspect', {}).stdout.trim(), 'running');
    writeFileSync(previous, JSON.stringify(own));
    assert.equal(task('update', settings).status, 0);
    assert.throws(() => readFileSync(previous), /ENOENT/);
    assert.equal(task('apply', { restart: true }).status, 0);
    assert.equal(task('inspect', { tail: 10 }).stdout.trim(), 'ok');
    assert.equal(task('update', settings, 'cleanup').stdout.trim(), 'cleanup-pending');
    assert.notEqual(task('remove', {}, 'cleanup').status, 0);
    assert.equal(task('inspect', {}).stdout.trim(), 'running');
    assert.equal(task('remove', {}).status, 0);
    assert.throws(() => readFileSync(previous), /ENOENT/);
    assert.equal(task('install', settings).status, 0);
    assert.equal(task('remove', {}).status, 0);
    writeFileSync(previous, JSON.stringify(own));
    assert.notEqual(task('install', settings, true).status, 0);
    assert.deepEqual(JSON.parse(readFileSync(previous, 'utf8')), own);
    assert.equal(task('install', settings).status, 0);
    assert.throws(() => readFileSync(previous), /ENOENT/);
    assert.equal(task('remove', {}).status, 0);
    const calls = readFileSync(join(dir, 'calls'), 'utf8');
    assert.match(calls, /-p 18081:8080\/tcp/);
    if (id === 'privatebin') assert.match(calls, /privatebin_data:\/srv\/data/);
    writeFileSync(join(dir, 'active'), '[{"Id":"other","Config":{"Labels":{}},"State":{"Status":"running"}}]');
    assert.notEqual(task('remove', {}).status, 0);
    assert.notEqual(task('install', settings).status, 0);
  });
}

test('Docker prerequisites are requested only for a valid install on an empty host', t => {
  const dir = mkdtempSync(join(tmpdir(), 'velafall-prerequisite-'));
  t.after(() => rmSync(dir, {recursive:true,force:true}));
  const {id,docker} = catalog.plugins.find(p=>p.id==='privatebin');
  const worker = new URL('../plugins/' + id + '/worker.sh', import.meta.url).pathname;
  const task = (op,image) => spawnSync('/bin/bash',[worker,op],{cwd:dir,env:{PATH:dir},
    input:JSON.stringify({port:18080,image}),encoding:'utf8'});
  for (const cmd of ['apt-get','systemctl']) {
    writeFileSync(join(dir,cmd),'#!/bin/bash\necho "$*" >> calls\n',{mode:0o700});
  }
  task('update',docker.image);
  task('install','invalid');
  assert.throws(()=>readFileSync(join(dir,'calls')));
  task('install',docker.image);
  assert.equal(readFileSync(join(dir,'calls'),'utf8'),'update\ninstall -y --no-remove docker.io\nenable --now docker.service\n');
});
