import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { classifyImageInputChange, isDigestOnlyDockerfileDiff, isImageInput } from './check-midnight-version.mjs';

const scriptPath = fileURLToPath(new URL('./check-midnight-version.mjs', import.meta.url));
const repoRoot = fileURLToPath(new URL('..', import.meta.url));

function runCheck(root, extraArgs = []) {
  const args = root ? [scriptPath, root, ...extraArgs] : [scriptPath, ...extraArgs];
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

function git(dir, args) {
  const result = spawnSync('git', args, { cwd: dir, encoding: 'utf8' });
  assert.equal(result.status, 0, `${args.join(' ')}\n${result.stderr}`);
  return result.stdout.trim();
}

function writeImageFiles(dir, digest) {
  const pluginDir = path.join(dir, 'plugins/midnight-protocol');
  fs.writeFileSync(path.join(pluginDir, 'Dockerfile'), `FROM python:3.12-slim@sha256:${digest}\nCOPY requirements.txt /tmp/requirements.txt\n`);
  fs.writeFileSync(path.join(pluginDir, 'requirements.txt'), 'fastapi==0.115.0\n');
  fs.writeFileSync(path.join(pluginDir, 'midnight/server.py'), 'def handler():\n    return None\n');
}

function withGitFixture(mutate, fn) {
  const dir = makeFixture();
  try {
    writeImageFiles(dir, '1'.repeat(64));
    git(dir, ['init', '-q']);
    git(dir, ['add', '.']);
    git(dir, ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-qm', 'base']);
    mutate(dir);
    git(dir, ['add', '.']);
    git(dir, ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-qm', 'head']);
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('classifies midnight image inputs and digest-only Dockerfile changes', () => {
  assert.equal(isImageInput('plugins/midnight-protocol/Dockerfile'), true);
  assert.equal(isImageInput('plugins/midnight-protocol/requirements.txt'), true);
  assert.equal(isImageInput('plugins/midnight-protocol/midnight/server.py'), true);
  assert.equal(isImageInput('plugins/midnight-protocol/server.mjs'), false);

  const diff = [
    `-FROM python:3.12-slim@sha256:${'1'.repeat(64)}`,
    `+FROM python:3.12-slim@sha256:${'2'.repeat(64)}`,
  ].join('\n');
  assert.equal(isDigestOnlyDockerfileDiff(diff), true);
  assert.equal(classifyImageInputChange(['plugins/midnight-protocol/Dockerfile'], diff), 'digest-only');
  assert.equal(classifyImageInputChange(['plugins/midnight-protocol/Dockerfile'], diff.replace('python:3.12-slim', 'python:3.13-slim')), 'changed');
  assert.equal(classifyImageInputChange(['plugins/midnight-protocol/server.mjs']), 'unchanged');
  assert.equal(classifyImageInputChange(['plugins/midnight-protocol/requirements.txt']), 'changed');
});

test('requires a version bump when application inputs change', () => {
  withGitFixture((dir) => {
    fs.writeFileSync(path.join(dir, 'plugins/midnight-protocol/requirements.txt'), 'fastapi==0.116.0\n');
  }, (dir) => {
    const result = runCheck(dir, ['--base-ref', 'HEAD~1', '--head-ref', 'HEAD']);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /image inputs changed but __version__ is unchanged/);
  });
});

test('accepts a version bump when application inputs change', () => {
  withGitFixture((dir) => {
    const pluginDir = path.join(dir, 'plugins/midnight-protocol');
    fs.writeFileSync(path.join(pluginDir, 'requirements.txt'), 'fastapi==0.116.0\n');
    fs.writeFileSync(path.join(pluginDir, 'midnight/__init__.py'), '__version__ = "2.0.3"\n');
    const serverPath = path.join(pluginDir, 'server.mjs');
    fs.writeFileSync(serverPath, fs.readFileSync(serverPath, 'utf8').replaceAll('2.0.2', '2.0.3'));
  }, (dir) => {
    const result = runCheck(dir, ['--base-ref', 'HEAD~1', '--head-ref', 'HEAD']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /image inputs: changed/);
  });
});

test('does not require a version bump for a digest-only Dockerfile refresh', () => {
  withGitFixture((dir) => {
    writeImageFiles(dir, '2'.repeat(64));
  }, (dir) => {
    const result = runCheck(dir, ['--base-ref', 'HEAD~1', '--head-ref', 'HEAD']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /image inputs: digest-only/);
  });
});

test('does not require a version bump when only control-plane files change', () => {
  withGitFixture((dir) => {
    const serverPath = path.join(dir, 'plugins/midnight-protocol/server.mjs');
    fs.writeFileSync(serverPath, `${fs.readFileSync(serverPath, 'utf8')}\n// control plane only\n`);
  }, (dir) => {
    const result = runCheck(dir, ['--base-ref', 'HEAD~1', '--head-ref', 'HEAD']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /image inputs: unchanged/);
  });
});
