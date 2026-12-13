import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { register } from '../plugins/caddy-manager/server.mjs';

const CONFIG_OK = '---DEMENTIA_CADDY_CONFIG_OK---';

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

  const issued = [];
  const ssh = {
    runExclusive: (_, fn) => fn(),
    getCredentials: (server) => server,
    sudo: () => '',
    shellQuote: (value) => `'${String(value).replace(/'/g, `'\\''`)}'`,
    executeCommand(_credentials, command) {
      if (command.includes("CADDY_MODE='config'")) return { code: 0, stdout: CONFIG_OK, stderr: '' };
      return { code: 0, stdout: '', stderr: '' };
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
    migration: { isBackgroundPaused: () => false },
    encryptSecret: (value) => `enc:${value}`,
    decryptSecret: (value) => String(value).startsWith('enc:') ? String(value).slice(4) : '',
    tls: {
      async issueDns01Cert({ domain, cfToken }) {
        issued.push({ domain, cfToken });
        return {
          certPem: '-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',
          keyPem: '-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----',
          expiresAt: '2027-06-01T00:00:00.000Z',
        };
      },
      async deployCertToNode() {},
    },
  });

  db.prepare("INSERT INTO plugin_caddy_instances (server_id, https_port, http_port, tls_mode, email, installed_at) VALUES (1, 443, NULL, 'alpn', NULL, datetime('now'))").run();

  async function api(method, path, body = {}, params = {}) {
    const handler = handlers[method + path];
    assert.ok(handler, `no handler for ${method}${path}`);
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
    await handler({ params, query: {}, body }, res);
    return res;
  }

  return { db, api, issued };
}

test('DNS-01 route update reuses stored Cloudflare token when patch omits cf_token', async (t) => {
  const { db, api, issued } = fixture(t);
  const token = 'cfToken_1234567890abcdef';

  const created = await api('post', '/servers/:id/routes', {
    domain: 'app.example.com',
    upstream: '127.0.0.1:8080',
    tls_mode: 'dns01',
    cf_token: token,
  }, { id: '1' });
  assert.equal(created.statusCode, 201);
  assert.equal(issued.length, 1);
  assert.equal(issued[0].cfToken, token);

  const updated = await api('put', '/servers/:id/routes/:routeId', {
    domain: 'new.example.com',
  }, { id: '1', routeId: String(created.body.id) });

  assert.equal(updated.statusCode, 200);
  assert.equal(issued.length, 2);
  assert.equal(issued[1].domain, 'new.example.com');
  assert.equal(issued[1].cfToken, token);
  assert.equal(db.prepare('SELECT cf_token_enc FROM plugin_caddy_route_secrets WHERE route_id = ?').get(created.body.id)?.cf_token_enc, `enc:${token}`);
});
