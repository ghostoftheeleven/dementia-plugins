import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { register } from '../plugins/midnight-protocol/server.mjs';

function fixture(t, { withCaddy = true, withRoute = true } = {}) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const origPrepare = db.prepare.bind(db);
  db.prepare = (sql) => {
    const stmt = origPrepare(sql);
    for (const method of ['run', 'get', 'all']) {
      const orig = stmt[method].bind(stmt);
      stmt[method] = (...params) => {
        if (params.some((p) => p === undefined)) {
          throw new TypeError(`Provided value cannot be bound to SQLite parameter (undefined in: ${sql.slice(0, 80)})`);
        }
        return orig(...params);
      };
    }
    return stmt;
  };

  db.exec(`
    CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES (1, 'ru-mail', '213.193.198.75', 'online', NULL);
  `);

  if (withCaddy) {
    db.exec(`
      CREATE TABLE plugin_caddy_instances (
        server_id INTEGER PRIMARY KEY,
        https_port INTEGER NOT NULL DEFAULT 443,
        http_port INTEGER,
        email TEXT
      );
      INSERT INTO plugin_caddy_instances (server_id, https_port, http_port, email) VALUES (1, 443, NULL, 'admin@example.com');
      CREATE TABLE plugin_caddy_routes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        server_id INTEGER NOT NULL,
        domain TEXT NOT NULL,
        upstream TEXT NOT NULL,
        tls_mode TEXT NOT NULL DEFAULT 'alpn',
        enabled INTEGER NOT NULL DEFAULT 1
      );
    `);
    if (withRoute) {
      db.exec(`
        INSERT INTO plugin_caddy_routes (server_id, domain, upstream, tls_mode, enabled)
        VALUES (1, 'midnight.example.com', 'http://127.0.0.1:8091', 'alpn', 1);
      `);
    }
  }

  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[method + path] = fn; };
  }

  const sshCalls = [];
  const sshInputs = [];
  let reservedPortsProvider = null;

  const ssh = {
    runExclusive: (_, fn) => fn(),
    getCredentials: (server) => server,
    sudo: () => '',
    shellQuote: (value) => `'${String(value).replace(/'/g, `'\\''`)}'`,
    executeCommand(_credentials, command, options = {}) {
      sshCalls.push(command);
      sshInputs.push(options.stdin || options.input || '');
      if (command.includes("MP_MODE='set_auth'")) {
        return { code: 0, stdout: '---DEMENTIA_MIDNIGHT_AUTH_UPDATED---\n', stderr: '' };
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
            'require_token=0',
            '---END_DEMENTIA_MIDNIGHT_STATUS---',
          ].join('\n'),
          stderr: '',
        };
      }
      return { code: 0, stdout: '', stderr: '' };
    },
  };

  class HttpError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  register({
    router,
    db,
    transaction: (fn) => fn(),
    asyncHandler: (fn) => fn,
    HttpError,
    parseId: (v) => Number(v),
    ssh,
    events: { log: () => {} },
    live: { notify: () => {} },
    encryptSecret: (v) => `enc:${v}`,
    decryptSecret: (v) => String(v).replace(/^enc:/, ''),
    registerReservedPorts: (fn) => { reservedPortsProvider = fn; },
  });

  // Создаём установленный инстанс Midnight Protocol
  db.exec(`
    INSERT INTO plugin_midnight_instances
      (server_id, web_port, access_token_enc, https_enabled, https_domain, https_port, https_mode, require_token, web_bind_local, updated_at)
    VALUES (1, 8091, 'enc:secret-token', 0, '', 443, 'alpn', 0, 1, datetime('now'));
  `);

  async function api(method, path, body = {}, params = {}, user = { role: 'admin' }) {
    const res = {
      statusCode: 200,
      body: null,
      status(code) { this.statusCode = code; return this; },
      json(payload) { this.body = payload; return this; },
    };
    await handlers[method + path]({ params, body, user }, res);
    return res;
  }

  return {
    api,
    db,
    sshCalls,
    sshInputs,
    getReservedPorts: () => reservedPortsProvider?.({ id: 1 }) ?? [],
  };
}

test('Midnight Protocol enables and disables HTTPS via Caddy Manager without reserving port 443', async (t) => {
  const { api, sshCalls, getReservedPorts } = fixture(t, { withCaddy: true, withRoute: true });

  const overview = await api('get', '/servers');
  assert.equal(overview.body.servers[0].caddy_manager_installed, true);
  assert.equal(overview.body.servers[0].caddy_manager_https_port, 443);

  const enabled = await api('post', '/servers/:id/https', {
    domain: 'midnight.example.com',
    mode: 'caddy',
  }, { id: '1' });
  assert.equal(enabled.statusCode, 200);
  assert.equal(enabled.body.https_enabled, true);
  assert.equal(enabled.body.https_mode, 'caddy');
  assert.equal(enabled.body.https_domain, 'midnight.example.com');
  assert.equal(enabled.body.web_url, 'https://midnight.example.com');
  assert.equal(enabled.body.caddy_route_id, 1);

  // Порт 443 не резервируется за Midnight Protocol — он остаётся за Caddy Manager
  assert.deepEqual(getReservedPorts(), [8091]);

  // Выключение HTTPS в режиме caddy не вызывает disable_https по SSH
  sshCalls.length = 0;
  const disabled = await api('delete', '/servers/:id/https', {}, { id: '1' });
  assert.equal(disabled.statusCode, 200);
  assert.equal(disabled.body.https_enabled, false);
  assert.ok(!sshCalls.some((c) => c.includes("MP_MODE='disable_https'")));
});

test('Midnight Protocol rejects mode=caddy when Caddy Manager or route is missing', async (t) => {
  const noCaddy = fixture(t, { withCaddy: false });
  await assert.rejects(
    () => noCaddy.api('post', '/servers/:id/https', { domain: 'midnight.example.com', mode: 'caddy' }, { id: '1' }),
    (err) => err.status === 400 && err.message.includes('Caddy Manager'),
  );

  const noRoute = fixture(t, { withCaddy: true, withRoute: false });
  await assert.rejects(
    () => noRoute.api('post', '/servers/:id/https', { domain: 'midnight.example.com', mode: 'caddy' }, { id: '1' }),
    (err) => err.status === 400 && err.message.includes('Маршрут'),
  );
});

test('Midnight Protocol sends secrets through SSH stdin, not command-line argv', async (t) => {
  const { api, db, sshCalls, sshInputs } = fixture(t);
  db.prepare("INSERT INTO plugin_midnight_state (key, value_enc, updated_at) VALUES ('vt_api_key', 'enc:vt-secret', datetime('now'))").run();

  const result = await api('post', '/servers/:id/auth', { require_token: true }, { id: '1' });
  assert.equal(result.statusCode, 200);
  assert.ok(sshCalls.length >= 1);
  assert.ok(sshInputs.length >= 1);
  assert.ok(!sshCalls[0].includes('secret-token'), 'token must not appear in SSH command argv');
  assert.ok(!sshCalls[0].includes('vt-secret'), 'VirusTotal key must not appear in SSH command argv');
  assert.ok(!sshCalls[0].includes('MP_TOKEN='), 'secret variable must not be assigned in SSH command argv');
  assert.ok(!sshCalls[0].includes('MP_VT_API_KEY='), 'VirusTotal variable must not be assigned in SSH command argv');
  assert.ok(sshInputs[0].includes("MP_TOKEN='secret-token'"), 'token must be prepended to stdin script');
  assert.ok(sshInputs[0].includes("MP_VT_API_KEY='vt-secret'"), 'VirusTotal key must be prepended to stdin script');
  assert.ok(!sshCalls[0].includes('script=$(cat)'), 'stdin script must not be copied into bash argv');
});

test('Midnight Protocol routes reject non-admin users defense-in-depth', async (t) => {
  const { api } = fixture(t);
  await assert.rejects(
    () => api('get', '/servers', {}, {}, { role: 'viewer' }),
    (err) => err.status === 403 && err.message.includes('администратору'),
  );
});

test('Midnight Protocol status detects ACCESS_TOKEN_FILE secrets instead of legacy env token', () => {
  const source = fs.readFileSync(new URL('../plugins/midnight-protocol/server.mjs', import.meta.url), 'utf8');
  assert.ok(source.includes("sed -n 's/^ACCESS_TOKEN_FILE=//p'"));
  assert.ok(!source.includes("sed -n 's/^ACCESS_TOKEN=//p'"));
  assert.ok(source.includes('[ ! -s'));
  assert.ok(source.includes('$MP_DIR/secrets/access_token'));
});

