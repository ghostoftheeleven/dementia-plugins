import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { compareVersions } from './plugin-version.mjs';

const root = process.argv[2];
if (!root) throw new Error('Укажите каталог Dementia Panel');
const manifest = pathToFileURL(path.resolve(root, 'server/src/services/plugin-manifest.ts'));
const panel = await import(manifest.href);
const raw = JSON.parse(readFileSync(new URL('../catalog.json', import.meta.url), 'utf8'));
const { plugins } = panel.validateCatalog(raw, true);
assert.equal(plugins.length, raw.plugins.length);
const versions = new Set(['1.0.0-beta', '1.0.0-rc.2', '1.0.0-rc.10', '1.0.0', '1.0.1']);
for (const plugin of raw.plugins) {
  versions.add(plugin.version);
  for (const entry of plugin.changelog ?? []) versions.add(entry.version);
}
for (const a of versions) {
  for (const b of versions) {
    assert.equal(Math.sign(compareVersions(a, b)), Math.sign(panel.compareVersions(a, b)), `${a} vs ${b}`);
  }
}
console.log(`Контракт панели: ${plugins.length} плагинов, ${versions.size} версий`);
