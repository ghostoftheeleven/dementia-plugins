import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { applyPublish } from './publish-plugin.mjs';
import { checkUpgrade, compareVersions } from './plugin-version.mjs';

const scriptPath = fileURLToPath(new URL('./check-catalog.mjs', import.meta.url));
const fixtureRoot = fileURLToPath(new URL('./fixtures/check-catalog/', import.meta.url));

function runValidator(fixture) {
  return spawnSync(process.execPath, [scriptPath], {
    cwd: path.join(fixtureRoot, fixture),
    encoding: 'utf8',
  });
}

function runValidatorOnData(data) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'catalog-check-'));
  fs.writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify(data));
  try {
    return spawnSync(process.execPath, [scriptPath], { cwd: dir, encoding: 'utf8' });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function validCatalog() {
  return {
    schema_version: 1,
    name: 'Test catalog',
    plugins: [{
      id: 'test.service',
      name: 'Test Service',
      short_description: 'Тестовый сервис',
      description: 'Полное описание тестового сервиса',
      author: 'tester',
      category: 'service',
      version: '1.0.0',
      kind: 'docker-service',
      changelog: [{ version: '1.0.0', changes: ['initial'] }],
      docker: {
        image: 'python:3.12-alpine@sha256:' + 'f'.repeat(64),
        ports: [{ host: 8080, container: 8080 }],
      },
    }],
  };
}

function mutateCatalog(mutate) {
  const catalog = validCatalog();
  mutate(catalog, catalog.plugins[0], catalog.plugins[0].docker);
  return catalog;
}

test('publication rejects repeats and downgrades without mutating the catalog', () => {
  const catalog = validCatalog();
  for (const version of ['1.0.0', '0.9.9', '1.0.0-rc.1']) {
    assert.throws(() => applyPublish(catalog, 'test.service', { version }), /выше/);
    assert.deepEqual(catalog, validCatalog());
  }
  assert.ok(compareVersions('1.0.0-rc.10', '1.0.0-rc.2') > 0);
  assert.ok(compareVersions('1.0.0', '1.0.0-beta') > 0);
  const previous = catalog.plugins[0];
  assert.doesNotThrow(() => checkUpgrade(previous, structuredClone(previous)));
  assert.throws(() => checkUpgrade(previous, { ...previous, name: 'Changed' }), /выше/);
  assert.doesNotThrow(() => checkUpgrade(previous, { ...previous, version: '1.0.1' }));
});

test('catalog rejects repeated releases in history', () => {
  const catalog = validCatalog();
  catalog.plugins[0].changelog.push({ version: '1.0.0', changes: ['duplicate'] });
  assert.match(runValidatorOnData(catalog).stderr, /strictly descending/);
});

function runRuntimeValidator({ owner = 'ghostoftheeleven', repo = 'velafall-plugins', mutate } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'catalog-runtime-url-'));
  try {
    const id = 'test-runtime';
    const commit = 'a'.repeat(40);
    const hash = 'b'.repeat(64);
    const runtimeUrl = (kind) => `https://raw.githubusercontent.com/${owner}/${repo}/${commit}/plugins/${id}/${kind}.mjs`;
    const plugin = {
      id,
      name: 'Test Runtime',
      short_description: 'Тестовый runtime-плагин',
      description: 'Полное описание тестового runtime-плагина',
      category: 'service',
      version: '1.0.0',
      kind: 'runtime',
      changelog: [{ version: '1.0.0', changes: ['initial'] }],
      runtime: {
        server_url: runtimeUrl('server'),
        server_sha256: hash,
        client_url: runtimeUrl('client'),
        client_sha256: hash,
      },
    };
    const catalog = {
      schema_version: 1,
      name: 'Test catalog',
      plugins: [plugin],
    };
    mutate?.(plugin, catalog);
    fs.writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify(catalog));
    return spawnSync(process.execPath, [scriptPath], { cwd: dir, encoding: 'utf8' });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('accepts numeric schema_version 1', () => {
  const result = runValidator('schema-version-1');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /catalog\.json validation passed/);
});

const invalidFixtures = [
  ['schema-version-missing', /missing required schema_version; expected numeric value 1/],
  ['schema-version-string', /schema_version must be numeric value 1, got string "1"/],
  ['schema-version-unsupported', /unsupported schema_version 2; expected numeric value 1/],
];

for (const [fixture, expectedError] of invalidFixtures) {
  test(`rejects ${fixture.replaceAll('-', ' ')}`, () => {
    const result = runValidator(fixture);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, expectedError);
  });
}

test('does not reject the canonical runtime owner and repo', () => {
  const result = runRuntimeValidator();
  assert.equal(result.status, 1, result.stdout);
  assert.doesNotMatch(result.stderr, /URL owner\/repo must be/);
  assert.match(result.stderr, /does not resolve to a commit/);
});

for (const [name, override] of [
  ['wrong owner', { owner: 'example' }],
  ['wrong repo', { repo: 'other-plugins' }],
]) {
  test(`rejects runtime URLs with ${name}`, () => {
    const result = runRuntimeValidator(override);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /URL owner\/repo must be ghostoftheeleven\/velafall-plugins/);
  });
}

function runSdk5RuntimeValidator(mutate) {
  return runRuntimeValidator({
    mutate(plugin) {
      plugin.sdk_version = 5;
      mutate?.(plugin);
    },
  });
}

test('accepts empty permissions for SDK5 runtime plugins', () => {
  const result = runSdk5RuntimeValidator((plugin) => { plugin.permissions = []; });
  assert.equal(result.status, 1, result.stdout);
  assert.match(result.stderr, /does not resolve to a commit/);
  assert.doesNotMatch(result.stderr, /permission/i);
});

test('accepts every allowed permission for SDK5 runtime plugins', () => {
  const result = runSdk5RuntimeValidator((plugin) => {
    plugin.permissions = [
      'db',
      'ssh',
      'telegram',
      'settings',
      'scheduler',
      'lifecycle',
      'tls',
      'secrets',
      'protocols',
      'backups',
      'subscriptions',
    ];
  });
  assert.equal(result.status, 1, result.stdout);
  assert.match(result.stderr, /does not resolve to a commit/);
  assert.doesNotMatch(result.stderr, /permission/i);
});

const invalidSdk5PermissionCases = [
  ['missing permissions', () => {}, /require a permissions array/],
  ['non-array permissions', (plugin) => { plugin.permissions = 'db'; }, /permissions must be an array of strings/],
  ['non-string permission', (plugin) => { plugin.permissions = ['db', 42]; }, /permissions entries must be non-empty strings/],
  ['unknown permission', (plugin) => { plugin.permissions = ['db', 'database']; }, /unknown permission "database"/],
  ['duplicate permission', (plugin) => { plugin.permissions = ['db', 'ssh', 'db']; }, /duplicate permission "db"/],
];

for (const [name, mutate, expectedError] of invalidSdk5PermissionCases) {
  test(`rejects SDK5 runtime manifest with ${name}`, () => {
    const result = runSdk5RuntimeValidator(mutate);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, expectedError);
  });
}

for (const sdkVersion of [1, 4]) {
  test(`does not require permissions for legacy SDK${sdkVersion} runtime plugins`, () => {
    const result = runRuntimeValidator({
      mutate(plugin) {
        plugin.sdk_version = sdkVersion;
      },
    });
    assert.equal(result.status, 1, result.stdout);
    assert.doesNotMatch(result.stderr, /permission/i);
  });
}

test('does not require permissions for SDK5 docker-service plugins', () => {
  const catalog = mutateCatalog((_, plugin) => {
    plugin.sdk_version = 5;
  });
  const result = runValidatorOnData(catalog);
  assert.equal(result.status, 0, result.stderr);
});

test('accepts a full docker-service spec with inputs, limits and output', () => {
  const catalog = mutateCatalog((_, plugin, docker) => {
    docker.env = { APP_SECRET: '{{secret:24}}', API_TOKEN: '{{input.API_TOKEN}}' };
    docker.volumes = ['test-data:/data'];
    docker.network_mode = 'bridge';
    docker.command = ['python', '/app/app.py'];
    docker.read_only = true;
    docker.inputs = [
      { key: 'API_TOKEN', label: 'Токен', type: 'password', required: true },
      { key: 'WORKERS', label: 'Воркеры', type: 'number', min: 1, max: 8, default: '2' },
    ];
    docker.memory_limit = '256m';
    docker.cpus = '0.5';
    docker.cap_drop = ['NET_RAW', 'SYS_ADMIN'];
    docker.output = [
      { label: 'Веб-адрес', value: 'http://{{host}}:{{port}}' },
      { label: 'Токен', value: '{{env.APP_SECRET}}' },
    ];
    plugin.sdk_version = 1;
    plugin.min_panel_version = '0.2.0';
  });
  const result = runValidatorOnData(catalog);
  assert.equal(result.status, 0, result.stderr);
});

test('accepts host network mode for official plugins', () => {
  const catalog = mutateCatalog((_, __, docker) => {
    docker.network_mode = 'host';
    delete docker.ports;
  });
  const result = runValidatorOnData(catalog);
  assert.equal(result.status, 0, result.stderr);
});

const invalidCases = [
  ['missing catalog name', (catalog) => { delete catalog.name; }, /missing non-empty string name/],
  ['invalid plugin id', (_, plugin) => { plugin.id = 'Test.Service'; }, /id must match/],
  ['missing short_description', (_, plugin) => { delete plugin.short_description; }, /short_description/],
  ['too long short_description', (_, plugin) => { plugin.short_description = 'x'.repeat(201); }, /short_description/],
  ['invalid category', (_, plugin) => { plugin.category = 'games'; }, /invalid category/],
  ['invalid kind', (_, plugin) => { plugin.kind = 'script'; }, /invalid kind/],
  ['missing changelog entry version format', (_, plugin) => { plugin.changelog = [{ version: '1.0', changes: [] }]; plugin.version = '1.0'; }, /must match X\.Y\.Z/],
  ['changelog entry with invalid version', (_, plugin) => { plugin.changelog.push({ version: 'beta', changes: [] }); }, /changelog entry has invalid version/],
  ['sdk_version out of range', (_, plugin) => { plugin.sdk_version = 0; }, /sdk_version/],
  ['invalid min_panel_version', (_, plugin) => { plugin.min_panel_version = 'soon'; }, /min_panel_version/],
  ['untagged docker image', (_, __, docker) => { docker.image = 'python'; }, /explicit version tag or digest/],
  ['docker image without digest pin', (_, __, docker) => { docker.image = 'python:3.12-alpine'; }, /pinned by digest/],
  ['latest docker image', (_, __, docker) => { docker.image = 'python:latest'; }, /explicit version tag or digest/],
  ['invalid port', (_, __, docker) => { docker.ports = [{ host: 0, container: 8080 }]; }, /invalid host\/container port/],
  ['lowercase env key', (_, __, docker) => { docker.env = { token: 'x' }; }, /docker\.env has invalid variable/],
  ['duplicate input keys', (_, __, docker) => {
    docker.inputs = [
      { key: 'TOKEN', label: 'A', type: 'text' },
      { key: 'TOKEN', label: 'B', type: 'text' },
    ];
  }, /duplicate docker\.inputs key/],
  ['min/max on non-number input', (_, __, docker) => {
    docker.inputs = [{ key: 'TOKEN', label: 'A', type: 'text', min: 1, max: 2 }];
  }, /min\/max are allowed only for number inputs/],
  ['min greater than max', (_, __, docker) => {
    docker.inputs = [{ key: 'WORKERS', label: 'A', type: 'number', min: 5, max: 2 }];
  }, /min is greater than max/],
  ['invalid memory_limit', (_, __, docker) => { docker.memory_limit = '256mb'; }, /memory_limit/],
  ['cpus out of range', (_, __, docker) => { docker.cpus = '64'; }, /cpus/],
  ['duplicate cap_drop', (_, __, docker) => { docker.cap_drop = ['NET_RAW', 'NET_RAW']; }, /duplicate capability/],
  ['lowercase cap_drop', (_, __, docker) => { docker.cap_drop = ['net_raw']; }, /invalid capability/],
  ['non-string command argument', (_, __, docker) => { docker.command = ['python', 42]; }, /command arguments must be strings/],
  ['invalid network_mode', (_, __, docker) => { docker.network_mode = 'host2'; }, /network_mode/],
  ['output entry without value', (_, __, docker) => { docker.output = [{ label: 'A', value: '' }]; }, /docker\.output entries require/],
  ['env references undeclared input', (_, __, docker) => {
    docker.env = { API_TOKEN: '{{input.MISSING}}' };
  }, /references undeclared input MISSING/],
  ['output references undeclared env', (_, __, docker) => {
    docker.output = [{ label: 'A', value: '{{env.MISSING}}' }];
  }, /references undeclared env MISSING/],
  ['script_url without sha256', (_, __, docker) => {
    docker.script_url = 'https://example.com/install.sh';
  }, /script_sha256/],
  ['host bind-mount volume', (_, __, docker) => { docker.volumes = ['/host/path:/data']; }, /named volume/],
];

for (const [name, mutate, expectedError] of invalidCases) {
  test(`rejects ${name}`, () => {
    const result = runValidatorOnData(mutateCatalog(mutate));
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, expectedError);
  });
}

test('Docker-сервис публикует отдельный проверяемый клиент без server.mjs', () => {
  const catalog = validCatalog();
  const plugin = applyPublish(catalog,'test.service',{version:'1.1.0',date:'2026-12-22',changes:['Экран сервиса'],
    pinCommit:'a'.repeat(40), hashes:{client:'b'.repeat(64)}});
  assert.equal(plugin.kind,'docker-service');
  assert.equal(plugin.runtime.server_url,undefined);
  assert.match(plugin.runtime.client_url,/\/a{40}\/plugins\/test\.service\/client\.mjs$/);
  assert.equal(plugin.runtime.client_sha256,'b'.repeat(64));
  plugin.runtime.client_url = plugin.runtime.client_url.replace('a'.repeat(40),'main');
  assert.match(runValidatorOnData(catalog).stderr,/moving branch/);
  plugin.runtime.server_url = plugin.runtime.client_url;
  assert.match(runValidatorOnData(catalog).stderr,/cannot ship server/);
});
