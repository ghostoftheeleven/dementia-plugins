import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const scriptPath = fileURLToPath(new URL('./check-midnight-version.mjs', import.meta.url));
const repoRoot = fileURLToPath(new URL('..', import.meta.url));

function runCheck(root) {
  const args = root ? [scriptPath, root] : [scriptPath];
  return spawnSync(process.execPath, args, { encoding: 'utf8' });
}

function makeFixture({ version = '2.0.2', tags = ['2.0.2', '2.0.2'] } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'midnight-version-'));
  const pluginDir = path.join(dir, 'plugins/midnight-protocol');
  fs.mkdirSync(path.join(pluginDir, 'midnight'), { recursive: true });
  fs.writeFileSync(path.join(pluginDir, 'midnight/__init__.py'), `__version__ = "${version}"\n`);
  const refs = tags.map((tag) => `ghcr.io/ghostoftheeleven/midnight-protocol:${tag}`);
  fs.writeFileSync(path.join(pluginDir, 'server.mjs'), [
    `const IMAGE = '${refs[0]}';`,
    ...refs.slice(1).map((ref) => `  "IMAGE=${ref}",`),
    '',
  ].join('\n'));
  return dir;
}

function withFixture(options, fn) {
  const dir = makeFixture(options);
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('passes on the real repository', () => {
  const result = runCheck(repoRoot);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /version check passed/);
});

test('passes when all image tags match __version__', () => {
  withFixture({}, (dir) => {
    const result = runCheck(dir);
    assert.equal(result.status, 0, result.stderr);
  });
});

test('rejects image tag drift from __version__', () => {
  withFixture({ version: '2.0.3', tags: ['2.0.2', '2.0.2'] }, (dir) => {
    const result = runCheck(dir);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /image tag 2\.0\.2 does not match __version__ 2\.0\.3/);
  });
});

test('rejects inconsistent tags inside server.mjs', () => {
  withFixture({ version: '2.0.2', tags: ['2.0.2', '2.0.1'] }, (dir) => {
    const result = runCheck(dir);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /does not match __version__/);
  });
});

test('rejects missing image reference', () => {
  withFixture({}, (dir) => {
    fs.writeFileSync(path.join(dir, 'plugins/midnight-protocol/server.mjs'), 'const IMAGE = "local";\n');
    const result = runCheck(dir);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /no ghcr\.io/);
  });
});
