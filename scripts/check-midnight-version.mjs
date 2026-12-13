#!/usr/bin/env node
// Проверяет, что тег docker-образа в server.mjs совпадает с __version__
// в midnight/__init__.py: workflow midnight-protocol.yml публикует образ
// ghcr.io/…/midnight-protocol:$__version__, поэтому расхождение означает,
// что панель скачивает образ, которого не существует в реестре.
//
// Использование: node scripts/check-midnight-version.mjs [repo-root]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = process.argv[2]
  ? path.resolve(process.argv[2])
  : fileURLToPath(new URL('..', import.meta.url));

const errors = [];

function fail(message) {
  errors.push(message);
}

const initPath = path.join(root, 'plugins/midnight-protocol/midnight/__init__.py');
const serverPath = path.join(root, 'plugins/midnight-protocol/server.mjs');

let initSource;
let serverSource;
try {
  initSource = fs.readFileSync(initPath, 'utf8');
} catch {
  fail(`cannot read ${initPath}`);
}
try {
  serverSource = fs.readFileSync(serverPath, 'utf8');
} catch {
  fail(`cannot read ${serverPath}`);
}

if (!errors.length) {
  const versionMatch = initSource.match(/__version__\s*=\s*"(\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?)"/);
  if (!versionMatch) {
    fail('midnight/__init__.py: cannot find __version__ = "X.Y.Z"');
  } else {
    const appVersion = versionMatch[1];
    const imageRefs = [...serverSource.matchAll(/ghcr\.io\/[a-z0-9-]+\/midnight-protocol:(\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?)/g)];
    if (imageRefs.length === 0) {
      fail('server.mjs: no ghcr.io/…/midnight-protocol:X.Y.Z image reference found');
    } else {
      const tags = new Set(imageRefs.map((m) => m[1]));
      for (const tag of tags) {
        if (tag !== appVersion) {
          fail(`server.mjs: image tag ${tag} does not match __version__ ${appVersion} — the image published by midnight-protocol.yml would not be found`);
        }
      }
    }
  }
}

if (errors.length) {
  console.error(`midnight-protocol version check failed (${errors.length} error${errors.length === 1 ? '' : 's'}):`);
  for (const err of errors) console.error(`- ${err}`);
  process.exit(1);
}

console.log('midnight-protocol version check passed');
