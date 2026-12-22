import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as flush } from 'node:timers/promises';

async function workspace(t, pluginId, readOnly = false) {
  const { mount } = await import('../plugins/' + pluginId + '/client.mjs');
  const handlers = new Map();
  const root = {
    set innerHTML(html) { this.html = html; handlers.clear(); },
    querySelectorAll(selector) {
      if (!selector.startsWith('[data-')) return [];
      const key = selector.slice(1, -1);
      return [...this.html.matchAll(new RegExp(' ' + key + '(?:="([^"]*)")?(?=[ >])', 'g'))].map(([, value]) => ({
        getAttribute: name => name === key ? value : null,
        addEventListener(type, handler) { handlers.set(key + ':' + value, handler); },
      }));
    },
  };
  const servers = [1, 2, 3].map(id => ({
    id, protocol: pluginId === 'amneziawg' ? 'awg' : 'vless', name: 'Сервер ' + id, host: '192.0.2.' + id,
    status: 'online', awg_version: 1, extra_ports: [443], remote_panel_id: id === 3 ? 9 : null,
    reality_sni: 'node' + id + '.example.org', cdn_enabled: id === 2, cdn_domain: 'cdn.example.org',
  }));
  const requests = [];
  const cleanup = mount(root, {
    servers, pluginId, readOnly,
    async apiFetch(path) {
      requests.push(path);
      if (path.endsWith('/sni-health')) return { nodes: [{ id: 2, suitable: false }], degraded_count: 1, total: 2 };
      if (path.endsWith('/reality-targets/test')) return { suitable: true, latency_ms: 39 };
      return { nodes: servers, clients: [{ name: 'Пример приложения' }] };
    },
  });
  t.after(cleanup);
  await flush();
  const click = (key, value) => {
    const handler = handlers.get('data-' + key + ':' + value);
    assert.ok(handler, key + ':' + value);
    handler();
  };
  return { root, click, view: value => click('vpn-view', value), requests };
}

test('AmneziaWG отделяет настройку портов и перенос локальных туннелей, сохраняет выбор', async t => {
  const { root, click, view } = await workspace(t, 'amneziawg');
  assert.match(root.html, /data-sync="3"/);
  assert.doesNotMatch(root.html, /data-mass-toggle|data-edit-extra/);
  view('ports');
  assert.doesNotMatch(root.html, /Сервер 3/);
  click('edit-extra', 1);
  view('upgrade');
  assert.doesNotMatch(root.html, /data-mass-toggle="3"/);
  click('mass-toggle', 1);
  view('ports');
  assert.match(root.html, /data-extra-input="1" value="443"/);
  view('upgrade');
  assert.match(root.html, /data-mass-toggle="1" aria-pressed="false"/);
});

test('VLESS показывает проблемные SNI первыми и фильтрует входы CDN', async t => {
  const { root, click, view, requests } = await workspace(t, 'vless-reality');
  view('cdn');
  assert.match(root.html, /Сервер 2/);
  assert.doesNotMatch(root.html, /Сервер [13]/);
  view('sni');
  assert.ok(root.html.indexOf('Сервер 2') < root.html.indexOf('Сервер 1'));
  click('check-sni', 2);
  await flush();
  assert.ok(requests.at(-1).endsWith('/reality-targets/test'));
  assert.match(root.html, /39 мс/);
  assert.match(root.html, /data-vpn-view="sni" aria-pressed="true"/);
});

for (const id of ['amneziawg', 'vless-reality']) {
  test(id + ' сохраняет режим просмотра во всех разделах', async t => {
    const { root, view } = await workspace(t, id, true);
    for (const section of id === 'amneziawg' ? ['nodes','ports','apps'] : ['nodes','sni','cdn','apps']) {
      view(section);
      assert.match(root.html, /data-guest-ok data-vpn-view=/);
      if (section !== 'apps') assert.match(root.html, /data-guest-ok data-open-server=/);
      assert.doesNotMatch(root.html, /data-(?:params|install|edit-extra|check-sni|check-all-sni|sync|mass-upgrade)|data-vpn-view="upgrade"/);
    }
    assert.match(root.html, /Пример приложения/);
  });
}
