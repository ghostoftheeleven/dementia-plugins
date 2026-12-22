import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as flush } from 'node:timers/promises';

// Runtime bundles are standalone. Exercise their event handlers without npm dependencies.
async function screen(t, id) {
  const { mount } = await import('../plugins/' + id + '/client.mjs');
  const servers = [1, 2].map(n => ({
    id: n, name: 'Узел ' + n, host: 'node' + n + '.test', installed: true, configured: true,
    routes: [{ id: 1, domain: 'app.test', upstream: '127.0.0.1:8000', enabled: true },
      { id: 2, domain: 'docs.test', route_type: 'static', enabled: false }],
  }));
  const requests = [];
  function control(value) {
    return { value, getAttribute: () => value, focus() {}, addEventListener(name, fn) { this[name] = fn; } };
  }
  const root = {
    set innerHTML(markup) {
      this.html = markup;
      this.picker = control('');
      this.sections = Array.from(markup.matchAll(/data-section="([^"]+)"/g), match => control(match[1]));
      this.routes = Array.from(markup.matchAll(/data-route-key="([^"]+)"/g), match => control(match[1]));
      this.search = markup.includes('data-route-search') ? control('') : null;
      this.empty = {};
    },
    querySelector(selector) {
      if (selector === '[data-host-picker]' || selector === '[data-caddy-node]') return this.picker;
      if (selector === '[data-route-search]') return this.search;
      if (selector === '[data-route-empty]') return this.empty;
      return null;
    },
    querySelectorAll(selector) {
      if (selector === '[data-section]') return this.sections;
      if (selector === '[data-route-key]') return this.routes;
      return [];
    },
    async open(key) {
      this.sections.find(button => button.value === key).click();
      await flush();
    },
    select(value) { this.picker.change({ currentTarget: { value } }); },
  };
  t.after(mount(root, { pluginId: id, servers, async apiFetch(url) {
    requests.push(url);
    if (url.endsWith('/status')) return { ...servers[0], status: 'running' };
    return { servers, mailboxes: [], domains: [], messages: [], total: 0, rewrites: [] };
  } }));
  await flush();
  return { root, requests };
}

test('AdGuard сохраняет раздел отдельно для каждой ноды и загружает правила по запросу', async t => {
  const { root, requests } = await screen(t, 'adguard-home');
  assert.doesNotMatch(root.html, /data-rewrite-domain/);
  await root.open('rules');
  assert.match(requests.at(-1), /servers\/1\/rewrites$/);
  assert.match(root.html, /data-rewrite-domain="1"/);
  root.select(2);
  assert.match(root.html, /data-section="overview" aria-pressed="true"/);
  await root.open('access');
  assert.match(root.html, /data-access-input="2"/);
  root.select(1);
  assert.match(root.html, /data-section="rules" aria-pressed="true"/);
});

test('Stalwart открывает разделы в один шаг и не загружает соседние списки', async t => {
  const { root, requests } = await screen(t, 'stalwart-mail');
  root.select(2);
  assert.equal(requests.length, 1);
  for (const [section, path] of [['mail', 'mailboxes'], ['domains', 'domains'], ['queue', 'queue']]) {
    const before = requests.length;
    await root.open(section);
    assert.equal(requests.length, before + 1);
    assert.ok(requests.at(-1).endsWith('/servers/2/' + path));
    assert.match(root.html, new RegExp('data-section="' + section + '" aria-pressed="true"'));
  }
  assert.match(root.html, /Очередь исходящих писем пуста/);
});

test('Caddy ищет маршруты на выбранном сервере по домену и адресу сервиса', async t => {
  const { root, requests } = await screen(t, 'caddy-manager');
  assert.equal(root.routes.length, 2);
  for (const [text, hidden] of [['DOCS', [true,false]], [':8000', [false,true]], ['other', [true,true]], ['', [false,false]]]) {
    root.search.value = text;
    root.search.input();
    assert.deepEqual(root.routes.map(route => route.hidden), hidden);
    assert.equal(root.empty.hidden, !hidden.every(Boolean));
  }
  root.select(2);
  assert.match(root.html, /data-open-server="2"/);
  assert.doesNotMatch(root.html, /data-open-server="1"/);
  assert.equal(requests.length, 3); // overview and two initial status checks
});
