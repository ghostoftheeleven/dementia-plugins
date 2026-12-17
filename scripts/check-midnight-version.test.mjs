import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { classifyImageInputChange, isDigestOnlyDockerfileDiff, isImageInput } from './check-midnight-version.mjs';
import { register, sshTunnelCommand, webAccess } from '../plugins/midnight-protocol/server.mjs';
import { httpUrlFor, sshTunnelCommandFor } from '../plugins/midnight-protocol/client.mjs';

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

function installFakeGit(dir, { changedFiles = '', dockerfileDiff = '', baseVersion = '2.0.2', headVersion = '2.0.2' } = {}) {
  const binDir = path.join(dir, 'fake-bin');
  fs.mkdirSync(binDir, { recursive: true });
  const encode = (value) => Buffer.from(value, 'utf8').toString('base64');
  const script = `#!/bin/sh
if [ "$1" = "-C" ]; then shift 2; fi
case "$1" in
  diff)
    if [ "$2" = "--name-only" ]; then
      printf '%s' '${encode(changedFiles)}' | base64 -d
    else
      printf '%s' '${encode(dockerfileDiff)}' | base64 -d
    fi
    ;;
  show)
    case "$2" in
      base:*) printf '%s\\n' '__version__ = "${baseVersion}"' ;;
      head:*) printf '%s\\n' '__version__ = "${headVersion}"' ;;
      *) exit 1 ;;
    esac
    ;;
  *) exit 1 ;;
esac
`;
  const gitPath = path.join(binDir, 'git');
  fs.writeFileSync(gitPath, script, { mode: 0o755 });
  return binDir;
}

function runCheckWithFakeGit(dir, fakeGitOptions) {
  const binDir = installFakeGit(dir, fakeGitOptions);
  return spawnSync(process.execPath, [scriptPath, dir, '--base-ref', 'base', '--head-ref', 'head'], {
    encoding: 'utf8',
    env: { ...process.env, PATH: `${binDir}${path.delimiter}${process.env.PATH}` },
  });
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
  withFixture({}, (dir) => {
    const result = runCheckWithFakeGit(dir, {
      changedFiles: 'plugins/midnight-protocol/requirements.txt\n',
    });
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /image inputs changed but __version__ is unchanged/);
  });
});

test('accepts a version bump when application inputs change', () => {
  withFixture({ version: '2.0.3', tags: ['2.0.3', '2.0.3'] }, (dir) => {
    const result = runCheckWithFakeGit(dir, {
      changedFiles: 'plugins/midnight-protocol/requirements.txt\nplugins/midnight-protocol/midnight/__init__.py\n',
      baseVersion: '2.0.2',
      headVersion: '2.0.3',
    });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /image inputs: changed/);
  });
});

test('does not require a version bump for a digest-only Dockerfile refresh', () => {
  withFixture({}, (dir) => {
    const dockerfileDiff = [
      `-FROM python:3.12-slim@sha256:${'1'.repeat(64)}`,
      `+FROM python:3.12-slim@sha256:${'2'.repeat(64)}`,
      '',
    ].join('\n');
    const result = runCheckWithFakeGit(dir, {
      changedFiles: 'plugins/midnight-protocol/Dockerfile\n',
      dockerfileDiff,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /image inputs: digest-only/);
  });
});

test('does not require a version bump when only control-plane files change', () => {
  withFixture({}, (dir) => {
    const result = runCheckWithFakeGit(dir, {
      changedFiles: 'plugins/midnight-protocol/server.mjs\n',
    });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /image inputs: unchanged/);
  });
});

test('midnight workflow checks tag immutability before publishing', () => {
  const workflow = fs.readFileSync(path.join(repoRoot, '.github/workflows/midnight-protocol.yml'), 'utf8');
  assert.match(workflow, /docker buildx imagetools inspect/);
  assert.match(workflow, /IMAGE_INPUTS: \$\{\{ steps\.inputs\.outputs\.image_inputs \}\}/);
  assert.match(workflow, /unchanged\|digest-only\) skip_existing=1/);
  assert.match(workflow, /if: steps\.check_tag\.outputs\.exists == 'false'/);
  assert.match(workflow, /перезапись запрещена, увеличьте __version__/);
});

test('loopback HTTP access uses a local URL and an SSH tunnel command', () => {
  const server = { host: '203.0.113.10', ssh_user: 'deploy', username: 'fallback' };
  const access = webAccess(server, {
    web_port: 8091,
    web_bind_local: true,
    https_enabled: false,
    https_domain: '',
  });
  assert.equal(access.web_url, 'http://127.0.0.1:8091');
  assert.equal(access.web_bind_local, true);
  assert.equal(access.ssh_tunnel_command, 'ssh -L 8091:127.0.0.1:8091 deploy@203.0.113.10');
  assert.equal(sshTunnelCommand({ host: '203.0.113.10', username: 'fallback' }, 8091), 'ssh -L 8091:127.0.0.1:8091 fallback@203.0.113.10');
  assert.equal(httpUrlFor(server, 8091, true), 'http://127.0.0.1:8091');
  assert.equal(sshTunnelCommandFor(server, 8091), 'ssh -L 8091:127.0.0.1:8091 deploy@203.0.113.10');
});

test('exposed HTTP and HTTPS access do not show tunnel instructions', () => {
  const server = { host: '203.0.113.10', username: 'deploy' };
  const exposed = webAccess(server, {
    web_port: 8091,
    web_bind_local: false,
    https_enabled: false,
    https_domain: '',
  });
  assert.equal(exposed.web_url, 'http://203.0.113.10:8091');
  assert.equal(exposed.ssh_tunnel_command, null);
  assert.equal(httpUrlFor(server, 8091, false), 'http://203.0.113.10:8091');

  const https = webAccess(server, {
    web_port: 8091,
    web_bind_local: true,
    https_enabled: true,
    https_domain: 'midnight.example.com',
    https_port: 8443,
  });
  assert.equal(https.web_url, 'https://midnight.example.com:8443');
  assert.equal(https.ssh_tunnel_command, null);
});

function midnightFixture(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER, username TEXT, ssh_user TEXT);
    INSERT INTO servers VALUES (1,'edge','203.0.113.10','online',NULL,'fallback','deploy');
  `);

  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (route, fn) => { handlers[`${method}${route}`] = fn; };
  }

  const commands = [];
  const ssh = {
    runExclusive: (_, fn) => fn(),
    getCredentials: (server) => server,
    sudo: () => '',
    shellQuote: (value) => `'${String(value).replace(/'/g, `'\\''`)}'`,
    executeCommand(_credentials, command) {
      commands.push(command);
      if (command.includes("MP_MODE='install'")) {
        return {
          code: 0,
          stdout: '---DEMENTIA_MIDNIGHT_OK---\nweb_port=8091\nweb_bind_local=1\n---END_DEMENTIA_MIDNIGHT_OK---\n',
          stderr: '',
        };
      }
      if (command.includes("MP_MODE='status'")) {
        return {
          code: 0,
          stdout: [
            '---DEMENTIA_MIDNIGHT_STATUS---',
            'app=running',
            'caddy=missing',
            'https_enabled=0',
            'https_domain=',
            'https_mode=alpn',
            'https_port=443',
            'web_port=8091',
            'web_bind_local=1',
            'healthy=1',
            'require_token=1',
            '---END_DEMENTIA_MIDNIGHT_STATUS---',
            '',
          ].join('\n'),
          stderr: '',
        };
      }
      return { code: 1, stdout: '', stderr: 'unexpected mode' };
    },
  };

  register({
    db,
    ssh,
    router,
    asyncHandler: (fn) => fn,
    transaction: (fn) => fn(),
    parseId: Number,
    HttpError: class extends Error {
      constructor(code, message) {
        super(message);
        this.status = code;
      }
    },
    events: { log: () => {} },
    live: { notify: () => {} },
    encryptSecret: (value) => `enc:${value}`,
    decryptSecret: (value) => String(value).startsWith('enc:') ? String(value).slice(4) : '',
  });

  async function api(method, route, body = {}, params = {}) {
    const handler = handlers[method + route];
    assert.ok(handler, `no handler for ${method}${route}`);
    const res = {
      statusCode: 200,
      body: undefined,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(value) {
        this.body = value;
        return this;
      },
    };
    await handler({ body, params, user: { role: 'admin' } }, res);
    return res;
  }

  return { api, commands };
}

test('fresh loopback install returns a usable local URL and tunnel instructions', async (t) => {
  const { api, commands } = midnightFixture(t);
  const beforeInstall = await api('get', '/servers');
  assert.equal(beforeInstall.body.servers[0].installed, false);
  assert.equal(beforeInstall.body.servers[0].web_bind_local, true);

  const installed = await api('post', '/servers/:id', { web_port: 8091 }, { id: '1' });
  assert.equal(installed.statusCode, 200);
  assert.equal(installed.body.web_url, 'http://127.0.0.1:8091');
  assert.equal(installed.body.web_url.includes('203.0.113.10'), false);
  assert.equal(installed.body.web_bind_local, true);
  assert.equal(installed.body.ssh_tunnel_command, 'ssh -L 8091:127.0.0.1:8091 deploy@203.0.113.10');
  assert.equal(commands.some((command) => command.includes("MP_WEB_BIND_LOCAL='1'")), true);

  const list = await api('get', '/servers');
  assert.equal(list.body.servers[0].web_url, 'http://127.0.0.1:8091');
  assert.equal(list.body.servers[0].ssh_tunnel_command, 'ssh -L 8091:127.0.0.1:8091 deploy@203.0.113.10');
});
