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

if (catalog.schema_version === undefined) {
  errors.push('catalog.json: missing required schema_version; expected numeric value 1');
} else if (typeof catalog.schema_version !== 'number') {
  errors.push(`catalog.json: schema_version must be numeric value 1, got ${typeof catalog.schema_version} ${JSON.stringify(catalog.schema_version)}`);
} else if (catalog.schema_version !== 1) {
  errors.push(`catalog.json: unsupported schema_version ${catalog.schema_version}; expected numeric value 1`);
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

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const VOLUME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}:\/[a-zA-Z0-9._/-]{1,120}$/;
const IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{1,255}$/;

function checkCommonMetadata(plugin) {
  const id = plugin.id;
  if (typeof plugin.name !== 'string' || !plugin.name.trim()) {
    errors.push(`${id}: missing non-empty string name`);
  }
  if (typeof plugin.description !== 'string' || !plugin.description.trim()) {
    errors.push(`${id}: missing non-empty string description`);
  }
  if (typeof plugin.version !== 'string' || !SEMVER_RE.test(plugin.version)) {
    errors.push(`${id}: version "${plugin.version}" must match X.Y.Z`);
  }
  if (!['runtime', 'docker-service', 'builtin'].includes(plugin.kind)) {
    errors.push(`${id}: invalid kind "${plugin.kind}"`);
  }
  if (plugin.sdk_version !== undefined) {
    if (!Number.isInteger(plugin.sdk_version) || plugin.sdk_version < 1) {
      errors.push(`${id}: sdk_version must be a positive integer`);
    }
  }
  if (plugin.min_panel_version !== undefined) {
    if (typeof plugin.min_panel_version !== 'string' || !SEMVER_RE.test(plugin.min_panel_version)) {
      errors.push(`${id}: min_panel_version must match X.Y.Z`);
    }
  }
  if (Array.isArray(plugin.changelog)) {
    if (plugin.changelog.length === 0) {
      errors.push(`${id}: changelog must not be empty`);
    } else if (plugin.changelog[0]?.version !== plugin.version) {
      errors.push(`${id}: first changelog entry (${plugin.changelog[0]?.version}) does not match plugin version (${plugin.version})`);
    }
  }
}

function checkDockerService(plugin) {
  const id = plugin.id;
  const d = plugin.docker;
  if (!d || typeof d !== 'object') {
    errors.push(`${id}: docker-service must define a docker object`);
    return;
  }
  if (typeof d.image !== 'string' || !IMAGE_RE.test(d.image)) {
    errors.push(`${id}: docker.image is missing or invalid`);
  } else if (/:latest$/i.test(d.image) || (!d.image.includes(':') && !d.image.includes('@sha256:'))) {
    errors.push(`${id}: docker.image (${d.image}) must use an explicit version tag or digest, not latest`);
  }
  if (!Array.isArray(d.ports) || d.ports.length === 0) {
    errors.push(`${id}: docker.ports must be a non-empty array`);
  } else {
    for (const p of d.ports) {
      if (!p || !Number.isInteger(p.host) || p.host < 1 || p.host > 65535 || !Number.isInteger(p.container) || p.container < 1 || p.container > 65535) {
        errors.push(`${id}: docker.ports entry has invalid host/container port`);
      }
      const proto = p?.protocol ?? p?.proto ?? 'tcp';
      if (proto !== 'tcp' && proto !== 'udp') {
        errors.push(`${id}: docker.ports entry has invalid protocol "${proto}"`);
      }
    }
  }
  if (d.volumes !== undefined) {
    if (!Array.isArray(d.volumes)) {
      errors.push(`${id}: docker.volumes must be an array`);
    } else {
      for (const vol of d.volumes) {
        if (typeof vol !== 'string' || !VOLUME_RE.test(vol)) {
          errors.push(`${id}: docker.volumes entry "${vol}" must be a named volume (name:/path), not a host bind-mount`);
        }
      }
    }
  }
  if (d.script_url !== undefined) {
    if (typeof d.script_url !== 'string' || !d.script_url.startsWith('https://')) {
      errors.push(`${id}: docker.script_url must use https://`);
    }
    if (!/^[0-9a-f]{64}$/.test(String(d.script_sha256 ?? '').toLowerCase())) {
      errors.push(`${id}: docker.script_url requires a lowercase 64-hex docker.script_sha256`);
    }
  }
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
  checkCommonMetadata(plugin);
  if (plugin.kind === 'docker-service') {
    checkDockerService(plugin);
    continue;
  }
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
