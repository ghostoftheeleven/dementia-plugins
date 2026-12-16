#!/usr/bin/env node
// Публикация плагина в catalog.json: пересчитывает SHA-256 бандлов, закрепляет URL
// на текущий HEAD-коммит, повышает версию и добавляет запись в changelog.
//
// Порядок: сначала коммит с кодом плагина, затем этот скрипт, затем коммит каталога.
//
//   node scripts/publish-plugin.mjs <plugin-id> [--version X.Y.Z] [--date YYYY-MM-DD] --change "текст" [--change ...]
//
// Без --version повышает patch-компонент. Для docker-service плагинов (без runtime-бандлов)
// обновляются только версия и changelog.
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareVersions, SEMVER_RE } from './plugin-version.mjs';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

export function bumpPatch(version) {
  const match = version.match(/^(\d+)\.(\d+)\.(\d+)([-.][a-zA-Z0-9.]+)?$/);
  if (!match) throw new Error(`Некорректная версия ${version}`);
  return `${Number(match[1])}.${Number(match[2])}.${Number(match[3]) + 1}`;
}

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function git(args) {
  return execSync(`git ${args}`, { cwd: repoRoot, encoding: 'utf8' }).trim();
}

/** Применяет публикацию к данным каталога: новая версия, changelog, бандлы по pinCommit. */
export function applyPublish(catalog, pluginId, { version, date, changes, pinCommit, hashes }) {
  const plugin = catalog.plugins.find((p) => p.id === pluginId);
  if (!plugin) throw new Error(`Плагин ${pluginId} не найден в catalog.json`);
  if (!SEMVER_RE.test(version)) throw new Error(`Версия ${version} не соответствует X.Y.Z`);
  if (compareVersions(version, plugin.version) <= 0) {
    throw new Error(`${pluginId}: версия ${version} должна быть выше ${plugin.version}`);
  }
  plugin.version = version;
  if (!Array.isArray(plugin.changelog)) plugin.changelog = [];
  plugin.changelog.unshift({ version, date, changes });
  if (plugin.runtime && hashes) {
    const baseUrl = plugin.runtime.server_url?.replace(/^(.+\/)[0-9a-f]{40}\/.*$/, '$1');
    if (!baseUrl) throw new Error(`${pluginId}: runtime.server_url не закреплён на коммит`);
    plugin.runtime.server_url = `${baseUrl}${pinCommit}/plugins/${pluginId}/server.mjs`;
    plugin.runtime.server_sha256 = hashes.server;
    if (plugin.runtime.client_url) {
      plugin.runtime.client_url = `${baseUrl}${pinCommit}/plugins/${pluginId}/client.mjs`;
      plugin.runtime.client_sha256 = hashes.client;
    }
  }
  return plugin;
}

function main() {
  const args = process.argv.slice(2);
  const pluginId = args[0];
  if (!pluginId || pluginId.startsWith('-')) {
    console.error('Использование: node scripts/publish-plugin.mjs <plugin-id> [--version X.Y.Z] [--date YYYY-MM-DD] --change "текст" [--change ...]');
    process.exit(2);
  }
  const changes = [];
  let version;
  let date;
  for (let i = 1; i < args.length; i += 1) {
    if (args[i] === '--change') changes.push(args[++i]);
    else if (args[i] === '--version') version = args[++i];
    else if (args[i] === '--date') date = args[++i];
    else {
      console.error(`Неизвестный аргумент: ${args[i]}`);
      process.exit(2);
    }
  }
  if (!changes.length || changes.some((c) => !c || !c.trim())) {
    console.error('Нужна хотя бы одна непустая запись --change');
    process.exit(2);
  }
  date = date || new Date().toISOString().slice(0, 10);

  const catalogPath = path.join(repoRoot, 'catalog.json');
  const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
  const plugin = catalog.plugins.find((p) => p.id === pluginId);
  if (!plugin) {
    console.error(`Плагин ${pluginId} не найден в catalog.json`);
    process.exit(1);
  }
  version = version || bumpPatch(plugin.version);

  const head = git('rev-parse HEAD');
  if (!/^[0-9a-f]{40}$/.test(head)) {
    console.error('Не удалось определить HEAD-коммит');
    process.exit(1);
  }

  let hashes;
  if (plugin.runtime) {
    const serverPath = path.join(repoRoot, 'plugins', pluginId, 'server.mjs');
    const clientPath = path.join(repoRoot, 'plugins', pluginId, 'client.mjs');
    for (const [file, label] of [[serverPath, 'server.mjs'], [clientPath, 'client.mjs']]) {
      const needClient = label === 'client.mjs' && plugin.runtime.client_url;
      if (label === 'server.mjs' || needClient) {
        if (!fs.existsSync(file)) {
          console.error(`${pluginId}: нет файла ${label}`);
          process.exit(1);
        }
        // Бандл в URL должен совпадать с содержимым pin-коммита: незакоммиченные правки недопустимы.
        const committed = execSync(`git rev-parse --verify --quiet HEAD:plugins/${pluginId}/${label} >/dev/null 2>&1 && git show HEAD:plugins/${pluginId}/${label} | sha256sum | cut -d' ' -f1 || echo missing`, { cwd: repoRoot, encoding: 'utf8', shell: '/bin/sh' }).trim();
        const worktree = sha256File(file);
        if (committed !== worktree) {
          console.error(`${pluginId}: ${label} отличается от HEAD — сначала закоммитьте изменения плагина`);
          process.exit(1);
        }
      }
    }
    hashes = { server: sha256File(serverPath) };
    if (plugin.runtime.client_url) hashes.client = sha256File(clientPath);
  }

  applyPublish(catalog, pluginId, { version, date, changes, pinCommit: head, hashes });
  fs.writeFileSync(catalogPath, `${JSON.stringify(catalog, null, 2)}\n`);
  console.log(`${pluginId}: опубликована версия ${version} (коммит ${head.slice(0, 12)})`);
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) main();
