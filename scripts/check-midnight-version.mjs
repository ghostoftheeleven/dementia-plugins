#!/usr/bin/env node
// Проверяет, что тег docker-образа в server.mjs совпадает с __version__
// в midnight/__init__.py: workflow midnight-protocol.yml публикует образ
// ghcr.io/…/midnight-protocol:$__version__, поэтому расхождение означает,
// что панель скачивает образ, которого не существует в реестре.
//
// При наличии base/head refs дополнительно требует bump __version__ для
// изменений входов образа. Digest-only обновление закреплённого базового
// образа не требует bump: оно влияет на следующую сборку, но не перезаписывает
// уже опубликованный immutable version tag.
//
// Использование: node scripts/check-midnight-version.mjs [repo-root] [--base-ref REF] [--head-ref REF]
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VERSION_RE = /__version__\s*=\s*"(\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?)"/;
const IMAGE_REF_RE = /ghcr\.io\/[a-z0-9-]+\/midnight-protocol:(\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?)/g;
const DIGEST_RE = /@sha256:[0-9a-f]{64}/g;

const INIT_REL = 'plugins/midnight-protocol/midnight/__init__.py';
const SERVER_REL = 'plugins/midnight-protocol/server.mjs';
const DOCKERFILE_REL = 'plugins/midnight-protocol/Dockerfile';
const REQUIREMENTS_REL = 'plugins/midnight-protocol/requirements.txt';
const IMAGE_INPUT_PREFIX = 'plugins/midnight-protocol/midnight/';

function normalizeRepoPath(file) {
  return String(file).replaceAll('\\', '/');
}

export function extractAppVersion(initSource) {
  return initSource.match(VERSION_RE)?.[1] ?? null;
}

export function extractImageTags(serverSource) {
  return [...serverSource.matchAll(IMAGE_REF_RE)].map((match) => match[1]);
}

export function isImageInput(file) {
  const normalized = normalizeRepoPath(file);
  return normalized === DOCKERFILE_REL
    || normalized === REQUIREMENTS_REL
    || normalized.startsWith(IMAGE_INPUT_PREFIX);
}

function normalizeDigestLine(line) {
  return line.replace(DIGEST_RE, '@sha256:<digest>');
}

export function isDigestOnlyDockerfileDiff(diffText) {
  const removed = [];
  const added = [];
  for (const line of String(diffText).split('\n')) {
    if (line.startsWith('--- ') || line.startsWith('+++ ') || line.startsWith('@@') || line.startsWith('\\ No newline')) continue;
    if (line.startsWith('-')) removed.push(line.slice(1));
    else if (line.startsWith('+')) added.push(line.slice(1));
  }
  if (removed.length === 0 || added.length === 0 || removed.length !== added.length) return false;
  return removed.every((line, index) => normalizeDigestLine(line) === normalizeDigestLine(added[index]));
}

export function classifyImageInputChange(changedFiles, dockerfileDiff = '') {
  const inputs = [...new Set((changedFiles || []).map(normalizeRepoPath).filter(isImageInput))];
  if (inputs.length === 0) return 'unchanged';
  if (inputs.every((file) => file === DOCKERFILE_REL) && isDigestOnlyDockerfileDiff(dockerfileDiff)) return 'digest-only';
  return 'changed';
}

function git(root, args) {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' });
}

function readVersionAtRef(root, ref) {
  const source = git(root, ['show', `${ref}:${INIT_REL}`]);
  const version = extractAppVersion(source);
  if (!version) throw new Error(`${ref}: cannot find __version__ = "X.Y.Z"`);
  return version;
}

export function inspectImageInputChange(root, baseRef, headRef = 'HEAD') {
  const changedFiles = git(root, ['diff', '--name-only', baseRef, headRef, '--', 'plugins/midnight-protocol'])
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
  const dockerfileDiff = git(root, ['diff', '--unified=0', baseRef, headRef, '--', DOCKERFILE_REL]);
  const baseVersion = readVersionAtRef(root, baseRef);
  const headVersion = readVersionAtRef(root, headRef);
  return {
    changedFiles,
    classification: classifyImageInputChange(changedFiles, dockerfileDiff),
    baseVersion,
    headVersion,
    versionChanged: baseVersion !== headVersion,
  };
}

function parseArgs(argv) {
  const positional = [];
  const options = { baseRef: null, headRef: 'HEAD' };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--base-ref') {
      options.baseRef = argv[index + 1] || null;
      index += 1;
    } else if (arg === '--head-ref') {
      options.headRef = argv[index + 1] || 'HEAD';
      index += 1;
    } else {
      positional.push(arg);
    }
  }
  return { positional, options };
}

function pullRequestRefs(root) {
  if (process.env.GITHUB_EVENT_NAME !== 'pull_request' || !process.env.GITHUB_BASE_REF) return null;
  if (!fs.existsSync(path.join(root, '.git'))) return null;
  let baseSha = '';
  try {
    const event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
    baseSha = event?.pull_request?.base?.sha || '';
  } catch {
    baseSha = '';
  }
  return { baseRef: baseSha || `origin/${process.env.GITHUB_BASE_REF}`, headRef: 'HEAD' };
}

function main() {
  const { positional, options } = parseArgs(process.argv.slice(2));
  const root = path.resolve(positional[0] || fileURLToPath(new URL('..', import.meta.url)));

  const errors = [];
  const fail = (message) => errors.push(message);

  const initPath = path.join(root, INIT_REL);
  const serverPath = path.join(root, SERVER_REL);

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
    const appVersion = extractAppVersion(initSource);
    if (!appVersion) {
      fail('midnight/__init__.py: cannot find __version__ = "X.Y.Z"');
    } else {
      const tags = new Set(extractImageTags(serverSource));
      if (tags.size === 0) {
        fail('server.mjs: no ghcr.io/…/midnight-protocol:X.Y.Z image reference found');
      } else {
        for (const tag of tags) {
          if (tag !== appVersion) {
            fail(`server.mjs: image tag ${tag} does not match __version__ ${appVersion} — the image published by midnight-protocol.yml would not be found`);
          }
        }
      }
    }
  }

  const releaseRefs = options.baseRef
    ? { baseRef: options.baseRef, headRef: options.headRef }
    : pullRequestRefs(root);

  if (!errors.length && releaseRefs) {
    try {
      const inputs = inspectImageInputChange(root, releaseRefs.baseRef, releaseRefs.headRef);
      console.log(`midnight-protocol image inputs: ${inputs.classification} (version ${inputs.baseVersion} -> ${inputs.headVersion})`);
      if (process.env.GITHUB_OUTPUT) {
        fs.appendFileSync(process.env.GITHUB_OUTPUT, `image_inputs=${inputs.classification}\nversion_changed=${inputs.versionChanged}\n`);
      }
      if (inputs.classification === 'changed' && !inputs.versionChanged) {
        fail(`plugins/midnight-protocol: image inputs changed but __version__ is unchanged (${inputs.headVersion}); a version bump is required before publishing the image`);
      }
    } catch (error) {
      fail(`cannot inspect midnight-protocol image inputs: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  if (errors.length) {
    console.error(`midnight-protocol version check failed (${errors.length} error${errors.length === 1 ? '' : 's'}):`);
    for (const err of errors) console.error(`- ${err}`);
    process.exit(1);
  }

  console.log('midnight-protocol version check passed');
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) main();
