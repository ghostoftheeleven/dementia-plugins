import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as flush } from 'node:timers/promises';

// Бандлы работают без импортов. Проверяем HTML реальных mount с ответами локального каталога.
async function workspace(id, readOnly = false) {
  const plugin = await import(`../plugins/${id}/client.mjs`);
  const root = {
    innerHTML: '',
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
  };
  const servers = [1, 2].map(n => ({
    id: n, name: 'Сервер ' + n, host: '192.0.2.' + n, installed: true, configured: true,
    status: 'running', ssh_port: 22, web_port: 3080, remote_panel_id: null,
    protocol: id === 'vless-reality' ? 'vless' : 'awg',
    routes: [{ id: n, domain: 'example.org', enabled: true }],
  }));
  const ctx = {
    pluginId: id, servers, server: servers[0], readOnly,
    async apiFetch(path) {
      if (path.endsWith('/status')) return servers[0];
      return { servers, nodes: servers, clients: [{ name: 'Приложение' }] };
    },
  };
  const mount = id === 'midnight-protocol' ? plugin.mountServerSlot : plugin.mount;
  const cleanup = mount(root, ctx);
  try { await flush(); return root.innerHTML; }
  finally { cleanup(); }
}

for (const [id, key, action] of [
  ['adguard-home', 'service-1', 'data-remove'],
  ['stalwart-mail', 'ops-1', 'data-restart'],
  ['rustdesk', 'service-1', 'data-remove'],
  ['caddy-manager', 'service-1', 'data-restart'],
  ['amneziawg', 'actions-1', 'data-diagnostics'],
  ['vless-reality', 'actions-1', 'data-check-sni'],
  ['midnight-protocol', 'service', 'data-action="remove"'],
]) {
  test(id + ': обслуживание свёрнуто, действия администратора недоступны гостю', async () => {
    const html = await workspace(id);
    const group = html.match(new RegExp(`<details data-panel="${key}"([^>]*)>([\\s\\S]*?)</details>`));
    assert.ok(group, key);
    assert.doesNotMatch(group[1], /\bopen\b/);
    assert.ok(group[2].includes(action), action);
    const guest = await workspace(id, true);
    assert.ok(guest.length > 0);
    assert.equal(guest.includes(action), false);
  });
}

test('обновление данных не закрывает выбранный раздел и не раскрывает его на другом сервере', async () => {
  const { mount } = await import('../plugins/amneziawg/client.mjs');
  const servers = [1, 2].map(id => ({ id, name: 'Сервер', protocol: 'awg', status: 'online' }));
  const root = { innerHTML: '', querySelectorAll: () => [], querySelector: () => null };
  const cleanup = mount(root, { servers, apiFetch: async () => ({ nodes: servers }) });
  try {
    assert.match(root.innerHTML, /data-panel="actions-1"/);
    root.querySelector = selector => selector === 'details[data-panel="actions-1"]' ? { open: true } : null;
    await flush();
    assert.match(root.innerHTML, /data-panel="actions-1" open/);
    assert.doesNotMatch(root.innerHTML, /data-panel="actions-2" open/);
  } finally { cleanup(); }
});
