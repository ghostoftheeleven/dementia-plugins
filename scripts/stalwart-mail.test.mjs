import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { register } from '../plugins/stalwart-mail/server.mjs';

const CERT_PEM_V1 = '-----BEGIN CERTIFICATE-----\nMIIB_TEST_CERT_V1\n-----END CERTIFICATE-----';
const KEY_PEM_V1 = '-----BEGIN PRIVATE KEY-----\nMIIE_TEST_KEY_V1\n-----END PRIVATE KEY-----';
const CERT_PEM_V2 = '-----BEGIN CERTIFICATE-----\nMIIB_TEST_CERT_V2\n-----END CERTIFICATE-----';
const KEY_PEM_V2 = '-----BEGIN PRIVATE KEY-----\nMIIE_TEST_KEY_V2\n-----END PRIVATE KEY-----';

function fixture(t, { usedPorts = new Set(), certBundle = null } = {}) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE servers(id INTEGER, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES (1, 'mail-node', '203.0.113.10', 'online', NULL);
  `);

  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[method + path] = fn; };
  }

  let currentCert = certBundle;
  let defaultCertId = null;
  const sshCalls = [];
  const jmapCalls = [];
  let reservedPortsProvider = null;

  const ssh = {
    runExclusive: (_, fn) => fn(),
    getCredentials: (server) => server,
    sudo: () => '',
    shellQuote: (value) => `'${String(value).replace(/'/g, `'\\''`)}'`,
    executeCommand(_credentials, command, opts = {}) {
      const input = opts.input ?? opts.stdin ?? '';
      sshCalls.push({ command, input });

      if (command.includes("STALWART_MODE='install'")) {
        const behind = command.includes("STALWART_BEHIND_CADDY='1'") ? '1' : '0';
        return {
          code: 0,
          stdout: [
            '---DEMENTIA_STALWART_OK---',
            'admin_port=8085',
            'webmail=0',
            'webmail_port=8086',
            `behind_caddy=${behind}`,
            'configured=1',
            'password=bootstrap-secret',
            '---END_DEMENTIA_STALWART_OK---',
          ].join('\n'),
          stderr: '',
        };
      }

      if (command.includes('DEMENTIA_STALWART_CADDY_CERT')) {
        if (!currentCert) {
          return {
            code: 0,
            stdout: '---DEMENTIA_STALWART_CADDY_CERT---\nstatus=missing\n---END_DEMENTIA_STALWART_CADDY_CERT---\n',
            stderr: '',
          };
        }
        return {
          code: 0,
          stdout: [
            '---DEMENTIA_STALWART_CADDY_CERT---',
            'status=ok',
            `source=${currentCert.source || 'acme'}`,
            `cert_b64=${Buffer.from(currentCert.certPem, 'utf8').toString('base64')}`,
            `key_b64=${Buffer.from(currentCert.keyPem, 'utf8').toString('base64')}`,
            '---END_DEMENTIA_STALWART_CADDY_CERT---',
          ].join('\n'),
          stderr: '',
        };
      }

      if (command.includes('/jmap/')) {
        const lines = input.split('\n');
        const body = JSON.parse(lines.slice(1).join('\n'));
        jmapCalls.push({ command, body });
        const [method, args, callId] = body.methodCalls[0];
        if (method === 'x:Certificate/set') {
          if (args.create) {
            return {
              code: 0,
              stdout: `${JSON.stringify({ methodResponses: [['x:Certificate/set', { created: { c1: { id: 'cert-1' } } }, callId]] })}\n200`,
              stderr: '',
            };
          }
          if (args.update) {
            const id = Object.keys(args.update)[0];
            return {
              code: 0,
              stdout: `${JSON.stringify({ methodResponses: [['x:Certificate/set', { updated: { [id]: null } }, callId]] })}\n200`,
              stderr: '',
            };
          }
        }
        if (method === 'x:SystemSettings/get') {
          return {
            code: 0,
            stdout: `${JSON.stringify({ methodResponses: [['x:SystemSettings/get', { list: [{ id: 'singleton', defaultCertificateId: defaultCertId }] }, callId]] })}\n200`,
            stderr: '',
          };
        }
        if (method === 'x:SystemSettings/set') {
          defaultCertId = args.update?.singleton?.defaultCertificateId ?? defaultCertId;
          return {
            code: 0,
            stdout: `${JSON.stringify({ methodResponses: [['x:SystemSettings/set', { updated: { singleton: null } }, callId]] })}\n200`,
            stderr: '',
          };
        }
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
    getUsedPorts: () => usedPorts,
    registerReservedPorts: (fn) => { reservedPortsProvider = fn; },
  });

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
    jmapCalls,
    getReservedPorts: () => reservedPortsProvider?.({ id: 1 }) ?? [],
    setCertBundle: (bundle) => { currentCert = bundle; },
    getDefaultCertId: () => defaultCertId,
  };
}

test('Stalwart DEPLOY_SCRIPT is valid bash', async (t) => {
  const { api, sshCalls } = fixture(t);
  await api('post', '/servers/:id', {
    mail_domain: 'example.com',
    mail_host: 'mail.example.com',
    behind_caddy: true,
  }, { id: '1' });
  const installCall = sshCalls.find((c) => c.command.includes("STALWART_MODE='install'"));
  assert.ok(installCall?.input);
  execFileSync('bash', ['-n'], { input: installCall.input });
});

test('behind_caddy mode frees port 443 and allows coexistence with Caddy on 443', async (t) => {
  // Порт 443 уже занят Caddy на ноде
  const { api, sshCalls, getReservedPorts } = fixture(t, { usedPorts: new Set([443]) });

  // Без behind_caddy установка должна отклоняться конфликтом порта 443
  await assert.rejects(
    () => api('post', '/servers/:id', {
      mail_domain: 'example.com',
      mail_host: 'mail.example.com',
      behind_caddy: false,
    }, { id: '1' }),
    (err) => err.status === 409 && err.message.includes('443'),
  );

  // С behind_caddy: true установка проходит и порт 443 не резервируется
  const installed = await api('post', '/servers/:id', {
    mail_domain: 'example.com',
    mail_host: 'mail.example.com',
    behind_caddy: true,
  }, { id: '1' });
  assert.equal(installed.statusCode, 200);
  assert.equal(installed.body.behind_caddy, true);
  assert.ok(!getReservedPorts().includes(443));
  assert.ok(getReservedPorts().includes(8443));
  assert.ok(getReservedPorts().includes(25));
  assert.ok(getReservedPorts().includes(8085));
  assert.ok(sshCalls.some((c) => c.command.includes("STALWART_BEHIND_CADDY='1'")));
});

test('sync-cert reads TLS cert from Caddy, uses admin_port JMAP, and updates on renewal', async (t) => {
  const { api, jmapCalls, setCertBundle, getDefaultCertId } = fixture(t, {
    certBundle: { source: 'acme', certPem: CERT_PEM_V1, keyPem: KEY_PEM_V1 },
  });

  await api('post', '/servers/:id', {
    mail_domain: 'example.com',
    mail_host: 'mail.example.com',
    admin_port: 8085,
    behind_caddy: true,
  }, { id: '1' });

  // Первая синхронизация: создаёт x:Certificate и выставляет defaultCertificateId
  const first = await api('post', '/servers/:id/sync-cert', {}, { id: '1' });
  assert.equal(first.statusCode, 200);
  assert.equal(first.body.synced, true);
  assert.equal(first.body.unchanged, false);
  assert.equal(first.body.cert_id, 'cert-1');
  assert.equal(getDefaultCertId(), 'cert-1');
  // Проверяем, что JMAP-запрос выполняется внутри контейнера dementia-stalwart (не зависит от порта 443 на хосте)
  assert.ok(jmapCalls.every((c) => c.command.includes('docker exec -i dementia-stalwart') && c.command.includes('https://127.0.0.1/jmap/')));

  // Повторная синхронизация с тем же сертификатом — без лишних JMAP-записей
  const beforeCount = jmapCalls.length;
  const second = await api('post', '/servers/:id/sync-cert', {}, { id: '1' });
  assert.equal(second.body.unchanged, true);
  assert.equal(jmapCalls.length, beforeCount);

  // После продления сертификата в Caddy — обновляет существующий cert-1
  setCertBundle({ source: 'dns01', certPem: CERT_PEM_V2, keyPem: KEY_PEM_V2 });
  const third = await api('post', '/servers/:id/sync-cert', {}, { id: '1' });
  assert.equal(third.body.synced, true);
  assert.equal(third.body.unchanged, false);
  assert.equal(third.body.source, 'dns01');
  const updateCall = jmapCalls.find((c) => c.body.methodCalls[0][0] === 'x:Certificate/set' && c.body.methodCalls[0][1].update?.['cert-1']);
  assert.ok(updateCall);
  assert.equal(updateCall.body.methodCalls[0][1].update['cert-1'].certificate.value, CERT_PEM_V2);
});

test('sync-cert returns 404 when Caddy has not issued the certificate yet', async (t) => {
  const { api } = fixture(t, { certBundle: null });
  await api('post', '/servers/:id', {
    mail_domain: 'example.com',
    mail_host: 'mail.example.com',
    behind_caddy: true,
  }, { id: '1' });

  await assert.rejects(
    () => api('post', '/servers/:id/sync-cert', {}, { id: '1' }),
    (err) => err.status === 404 && err.message.includes('mail.example.com'),
  );
});
