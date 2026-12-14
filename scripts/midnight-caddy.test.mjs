import assert from 'node:assert/strict';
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
  let reservedPortsProvider = null;

  const ssh = {
    runExclusive: (_, fn) => fn(),
    getCredentials: (server) => server,
    sudo: () => '',
    shellQuote: (value) => `'${String(value).replace(/'/g, `'\\''`)}'`,
    executeCommand(_credentials, command) {
      sshCalls.push(command);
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
    VALUES (1, 8091, NULL, 0, '', 443, 'alpn', 0, 1, datetime('now'));
  `);

  async function api(method, path, body = {}, params = {}) {
    const res = {
      statusCode: 200,
      body: null,
      status(code) { this.statusCode = code; return this; },
      json(payload) { this.body = payload; return this; },
    };
    await handlers[method + path]({ params, body }, res);
    return res;
  }

  return {
    api,
    db,
    sshCalls,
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
