#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const errors = [];
let catalog;
try {
  catalog = JSON.parse(readFileSync('catalog.json', 'utf8'));
} catch (error) {
  console.error(`catalog.json is not valid JSON: ${error.message}`);
  process.exit(1);
}

if (!Array.isArray(catalog.plugins)) {
  errors.push('catalog.json: plugins must be an array');
}

function git(args) {
  return execFileSync('git', args, {
    encoding: 'buffer',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 32 * 1024 * 1024,
  });
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function checkRuntimeUrl(plugin, kind) {
  const id = plugin.id;
  const urlKey = `${kind}_url`;
  const shaKey = `${kind}_sha256`;
  const url = plugin.runtime?.[urlKey];
  const expectedHash = String(plugin.runtime?.[shaKey] ?? '').toLowerCase();
  const label = `${id}.${kind}`;

  if (typeof url !== 'string' || !url) {
    errors.push(`${label}: missing runtime.${urlKey}`);
    return;
  }
  if (!/^[0-9a-f]{64}$/.test(expectedHash)) {
    errors.push(`${label}: runtime.${shaKey} must be a lowercase SHA-256 hex digest`);
  }
  if (url.includes('/main/') || url.includes('/master/')) {
    errors.push(`${label}: URL must not use a moving branch ref (${url})`);
  }

  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    errors.push(`${label}: invalid URL`);
    return;
  }
  if (parsed.protocol !== 'https:' || parsed.hostname !== 'raw.githubusercontent.com') {
    errors.push(`${label}: URL must be an https://raw.githubusercontent.com URL`);
    return;
  }

  const parts = parsed.pathname.split('/').filter(Boolean);
  if (parts.length !== 6 || parts[2] === undefined || parts[3] !== 'plugins' || parts[4] !== id || parts[5] !== `${kind}.mjs`) {
    errors.push(`${label}: URL must have the form /:owner/:repo/:commit/plugins/${id}/${kind}.mjs`);
    return;
  }

  const ref = parts[2];
  if (!/^[0-9a-f]{40}$/.test(ref)) {
    errors.push(`${label}: URL ref "${ref}" must be a full lowercase 40-character commit SHA`);
    return null;
  }

  let resolves = true;
  try {
    git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]);
  } catch {
    errors.push(`${label}: ref ${ref} does not resolve to a commit in this repository`);
    resolves = false;
  }

  if (resolves) {
    const objectPath = `${ref}:plugins/${id}/${kind}.mjs`;
    let content;
    try {
      content = git(['show', objectPath]);
    } catch {
      errors.push(`${label}: git show ${objectPath} failed`);
      return ref;
    }

    const actualHash = sha256(content);
    if (/^[0-9a-f]{64}$/.test(expectedHash) && actualHash !== expectedHash) {
      errors.push(`${label}: SHA-256 mismatch: catalog has ${expectedHash}, ${objectPath} has ${actualHash}`);
    }
  }
  return ref;
}

const seen = new Set();
for (const plugin of catalog.plugins ?? []) {
  if (!plugin || typeof plugin !== 'object') {
    errors.push('catalog.json: plugin entries must be objects');
    continue;
  }
  if (typeof plugin.id !== 'string' || !plugin.id) {
    errors.push('catalog.json: every plugin must have a non-empty string id');
    continue;
  }
  if (seen.has(plugin.id)) errors.push(`${plugin.id}: duplicate plugin id`);
  seen.add(plugin.id);
  if (plugin.kind !== 'runtime') continue;
  const serverRef = checkRuntimeUrl(plugin, 'server');
  const clientRef = checkRuntimeUrl(plugin, 'client');
  if (serverRef && clientRef && serverRef !== clientRef) {
    errors.push(`${plugin.id}: server_url and client_url must point to the same commit`);
  }
}

if (errors.length > 0) {
  console.error(`catalog.json validation failed (${errors.length} error${errors.length === 1 ? '' : 's'}):`);
  for (const error of errors) console.error(`- ${error}`);
  process.exit(1);
}

const runtimeCount = (catalog.plugins ?? []).filter((plugin) => plugin?.kind === 'runtime').length;
console.log(`catalog.json validation passed (${runtimeCount} runtime plugins)`);
