#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { checkUpgrade, compareVersions, SEMVER_RE } from './plugin-version.mjs';

const errors = [];
const EXPECTED_RUNTIME_REPOSITORY = 'ghostoftheeleven/velafall-plugins';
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

if (typeof catalog.name !== 'string' || !catalog.name.trim() || catalog.name.trim().length > 100) {
  errors.push('catalog.json: missing non-empty string name (up to 100 chars)');
}

if (!Array.isArray(catalog.plugins)) {
  errors.push('catalog.json: plugins must be an array');
} else if (catalog.plugins.length > 200) {
  errors.push('catalog.json: plugins must contain at most 200 entries');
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
  if (`${parts[0]}/${parts[1]}` !== EXPECTED_RUNTIME_REPOSITORY) {
    errors.push(`${label}: URL owner/repo must be ${EXPECTED_RUNTIME_REPOSITORY}`);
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

const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const VOLUME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}:\/[a-zA-Z0-9._/-]{1,120}$/;
const IMAGE_RE = /^[a-z0-9][a-z0-9._/:@-]{1,180}$/i;
const ENV_KEY_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
const MEMORY_LIMIT_RE = /^\d+[kmg]$/i;
const CPUS_RE = /^\d+(\.\d+)?$/;
const CAP_DROP_RE = /^[A-Z_]{2,32}$/;
const CATEGORIES = new Set(['vpn', 'service', 'network', 'utility']);
const SDK5_PERMISSIONS = new Set([
  'db',
  'ssh',
  'telegram',
  'settings',
  'scheduler',
  'lifecycle',
  'tls',
  'secrets',
  'protocols',
  'backups',
  'subscriptions',
]);

function checkCommonMetadata(plugin) {
  const id = plugin.id;
  if (!PLUGIN_ID_RE.test(id)) {
    errors.push(`${id}: id must match ${PLUGIN_ID_RE}`);
  }
  if (typeof plugin.name !== 'string' || !plugin.name.trim() || plugin.name.trim().length > 80) {
    errors.push(`${id}: missing non-empty string name (up to 80 chars)`);
  }
  if (typeof plugin.short_description !== 'string' || !plugin.short_description.trim() || plugin.short_description.trim().length > 200) {
    errors.push(`${id}: missing non-empty string short_description (up to 200 chars)`);
  }
  if (typeof plugin.description !== 'string' || !plugin.description.trim()) {
    errors.push(`${id}: missing non-empty string description`);
  }
  if (!CATEGORIES.has(plugin.category)) {
    errors.push(`${id}: invalid category "${plugin.category}"`);
  }
  if (typeof plugin.version !== 'string' || !SEMVER_RE.test(plugin.version)) {
    errors.push(`${id}: version "${plugin.version}" must match X.Y.Z`);
  }
  if (!['runtime', 'docker-service', 'builtin'].includes(plugin.kind)) {
    errors.push(`${id}: invalid kind "${plugin.kind}"`);
  }
  if (plugin.sdk_version !== undefined) {
    if (!Number.isInteger(plugin.sdk_version) || plugin.sdk_version < 1 || plugin.sdk_version > 100) {
      errors.push(`${id}: sdk_version must be an integer in range 1–100`);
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
    } else {
      if (plugin.changelog[0]?.version !== plugin.version) {
        errors.push(`${id}: first changelog entry (${plugin.changelog[0]?.version}) does not match plugin version (${plugin.version})`);
      }
      let previous;
      for (const entry of plugin.changelog) {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          errors.push(`${id}: changelog entries must be objects`);
          continue;
        }
        if (typeof entry.version !== 'string' || !SEMVER_RE.test(entry.version)) {
          errors.push(`${id}: changelog entry has invalid version "${entry.version}"`);
        } else {
          if (previous && compareVersions(previous, entry.version) <= 0) {
            errors.push(`${id}: changelog versions must be strictly descending`);
          }
          previous = entry.version;
        }
        if (entry.changes !== undefined && !Array.isArray(entry.changes)) {
          errors.push(`${id}: changelog entry changes must be an array`);
        }
      }
    }
  }
}

function checkSdk5Permissions(plugin) {
  const id = plugin.id;
  const permissions = plugin.permissions;
  if (permissions === undefined) {
    errors.push(`${id}: sdk_version 5 runtime plugins require a permissions array (use [] for no permissions)`);
    return;
  }
  if (!Array.isArray(permissions)) {
    errors.push(`${id}: permissions must be an array of strings`);
    return;
  }
  const seen = new Set();
  for (const permission of permissions) {
    if (typeof permission !== 'string' || !permission) {
      errors.push(`${id}: permissions entries must be non-empty strings`);
      continue;
    }
    if (!SDK5_PERMISSIONS.has(permission)) {
      errors.push(`${id}: unknown permission "${permission}"`);
    }
    if (seen.has(permission)) {
      errors.push(`${id}: duplicate permission "${permission}"`);
    }
    seen.add(permission);
  }
}

function checkDockerInputs(id, raw) {
  if (raw === undefined) return new Set();
  if (!Array.isArray(raw) || raw.length > 16) {
    errors.push(`${id}: docker.inputs must be an array (up to 16 entries)`);
    return new Set();
  }
  const seen = new Set();
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      errors.push(`${id}: docker.inputs entries must be objects`);
      continue;
    }
    const key = typeof item.key === 'string' ? item.key : '';
    if (!ENV_KEY_RE.test(key)) {
      errors.push(`${id}: docker.inputs has invalid key "${key || '(empty)'}"`);
    } else if (seen.has(key)) {
      errors.push(`${id}: duplicate docker.inputs key "${key}"`);
    }
    if (key) seen.add(key);

    const label = typeof item.label === 'string' ? item.label.trim() : '';
    if (!label || label.length > 80) {
      errors.push(`${id}: docker.inputs ${key || '(empty)'} requires a label up to 80 chars`);
    }
    if (!['text', 'number', 'password', 'boolean'].includes(item.type)) {
      errors.push(`${id}: docker.inputs ${key} has invalid type "${item.type}"`);
    }
    if (item.default !== undefined && (typeof item.default !== 'string' || item.default.length > 512)) {
      errors.push(`${id}: docker.inputs ${key} default must be a string up to 512 chars`);
    }
    if (item.placeholder !== undefined && (typeof item.placeholder !== 'string' || item.placeholder.length > 128)) {
      errors.push(`${id}: docker.inputs ${key} placeholder must be a string up to 128 chars`);
    }
    if (item.required !== undefined && typeof item.required !== 'boolean') {
      errors.push(`${id}: docker.inputs ${key} required must be boolean`);
    }
    const hasMin = item.min !== undefined;
    const hasMax = item.max !== undefined;
    if ((hasMin || hasMax) && item.type !== 'number') {
      errors.push(`${id}: docker.inputs ${key} min/max are allowed only for number inputs`);
    }
    const min = hasMin ? Number(item.min) : undefined;
    const max = hasMax ? Number(item.max) : undefined;
    if ((hasMin && !Number.isFinite(min)) || (hasMax && !Number.isFinite(max))) {
      errors.push(`${id}: docker.inputs ${key} min/max must be numeric`);
    }
    if (min !== undefined && max !== undefined && Number.isFinite(min) && Number.isFinite(max) && min > max) {
      errors.push(`${id}: docker.inputs ${key} min is greater than max`);
    }
  }
  return seen;
}

function checkDockerService(plugin) {
  const id = plugin.id;
  const d = plugin.docker;
  if (!d || typeof d !== 'object' || Array.isArray(d)) {
    errors.push(`${id}: docker-service must define a docker object`);
    return;
  }
  if (typeof d.image !== 'string' || !IMAGE_RE.test(d.image.trim())) {
    errors.push(`${id}: docker.image is missing or invalid`);
  } else if (/:latest$/i.test(d.image) || (!d.image.includes(':') && !d.image.includes('@sha256:'))) {
    errors.push(`${id}: docker.image (${d.image}) must use an explicit version tag or digest, not latest`);
  } else if (!/@sha256:[0-9a-f]{64}/.test(d.image)) {
    errors.push(`${id}: docker.image (${d.image}) must be pinned by digest (@sha256:…) — run: node scripts/image-pins.mjs pin`);
  }

  if (d.ports !== undefined) {
    if (!Array.isArray(d.ports)) {
      errors.push(`${id}: docker.ports must be an array`);
    } else {
      for (const p of d.ports) {
        if (!p || typeof p !== 'object' || Array.isArray(p)) {
          errors.push(`${id}: docker.ports entries must be objects`);
          continue;
        }
        if (!Number.isInteger(p.host) || p.host < 1 || p.host > 65535 || !Number.isInteger(p.container) || p.container < 1 || p.container > 65535) {
          errors.push(`${id}: docker.ports entry has invalid host/container port`);
        }
        const proto = p.protocol ?? 'tcp';
        if (proto !== 'tcp' && proto !== 'udp') {
          errors.push(`${id}: docker.ports entry has invalid protocol "${proto}"`);
        }
      }
    }
  }

  if (d.env !== undefined) {
    if (!d.env || typeof d.env !== 'object' || Array.isArray(d.env)) {
      errors.push(`${id}: docker.env must be an object`);
    } else {
      for (const [key, value] of Object.entries(d.env)) {
        if (!ENV_KEY_RE.test(key) || typeof value !== 'string' || value.length > 512) {
          errors.push(`${id}: docker.env has invalid variable "${key}"`);
        }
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

  const networkMode = d.network_mode ?? 'bridge';
  if (networkMode !== 'bridge' && networkMode !== 'host') {
    errors.push(`${id}: docker.network_mode must be bridge or host`);
  }

  if (d.command !== undefined) {
    if (!Array.isArray(d.command)) {
      errors.push(`${id}: docker.command must be an array`);
    } else {
      for (const arg of d.command) {
        if (typeof arg !== 'string' || arg.length > 256) {
          errors.push(`${id}: docker.command arguments must be strings up to 256 chars`);
        }
      }
    }
  }

  if (d.output !== undefined) {
    if (!Array.isArray(d.output)) {
      errors.push(`${id}: docker.output must be an array`);
    } else {
      for (const item of d.output) {
        if (!item || typeof item !== 'object' || Array.isArray(item) || typeof item.label !== 'string' || !item.label.trim() || typeof item.value !== 'string' || !item.value.trim()) {
          errors.push(`${id}: docker.output entries require non-empty label and value`);
        }
      }
    }
  }

  if (d.read_only !== undefined && typeof d.read_only !== 'boolean') {
    errors.push(`${id}: docker.read_only must be boolean`);
  }

  const inputKeys = checkDockerInputs(id, d.inputs);

  if (d.memory_limit !== undefined) {
    if (typeof d.memory_limit !== 'string' || !MEMORY_LIMIT_RE.test(d.memory_limit.trim())) {
      errors.push(`${id}: docker.memory_limit must use the form 128m, 512k or 2g`);
    }
  }

  if (d.cpus !== undefined) {
    const rawCpus = typeof d.cpus === 'string' ? d.cpus.trim() : '';
    const cpuValue = Number(rawCpus);
    if (!CPUS_RE.test(rawCpus) || !Number.isFinite(cpuValue) || cpuValue < 0.1 || cpuValue > 32) {
      errors.push(`${id}: docker.cpus must be numeric in range 0.1–32`);
    }
  }

  if (d.cap_drop !== undefined) {
    if (!Array.isArray(d.cap_drop) || d.cap_drop.length > 16) {
      errors.push(`${id}: docker.cap_drop must be an array (up to 16 capabilities)`);
    } else {
      const seenCaps = new Set();
      for (const cap of d.cap_drop) {
        if (typeof cap !== 'string' || !CAP_DROP_RE.test(cap)) {
          errors.push(`${id}: invalid capability in docker.cap_drop: ${String(cap)}`);
          continue;
        }
        if (seenCaps.has(cap)) errors.push(`${id}: duplicate capability in docker.cap_drop: ${cap}`);
        seenCaps.add(cap);
      }
    }
  }

  if (d.script_url !== undefined) {
    if (typeof d.script_url !== 'string' || !d.script_url.startsWith('https://')) {
      errors.push(`${id}: docker.script_url must use https://`);
    }
    if (!/^[0-9a-f]{64}$/.test(String(d.script_sha256 ?? ''))) {
      errors.push(`${id}: docker.script_url requires a lowercase 64-hex docker.script_sha256`);
    }
  }

  if (d.env && typeof d.env === 'object' && !Array.isArray(d.env)) {
    for (const [key, value] of Object.entries(d.env)) {
      if (typeof value !== 'string') continue;
      for (const match of value.matchAll(/\{\{input\.([A-Z0-9_]+)\}\}/g)) {
        if (!inputKeys.has(match[1])) errors.push(`${id}: docker.env ${key} references undeclared input ${match[1]}`);
      }
    }
  }
  if (Array.isArray(d.output)) {
    const env = d.env && typeof d.env === 'object' && !Array.isArray(d.env) ? d.env : {};
    for (const item of d.output) {
      if (!item || typeof item.value !== 'string') continue;
      for (const match of item.value.matchAll(/\{\{env\.([A-Z0-9_]+)\}\}/g)) {
        if (!(match[1] in env)) errors.push(`${id}: docker.output "${item.label}" references undeclared env ${match[1]}`);
      }
    }
  }
}

const base = process.env.CATALOG_BASE_SHA;
const baseline = new Map();
if (base && !/^0{40}$/.test(base)) {
  if (!/^[0-9a-f]{40}$/.test(base)) throw new Error('Invalid CATALOG_BASE_SHA');
  const old = JSON.parse(execFileSync('git', ['show', `${base}:catalog.json`], { encoding: 'utf8' }));
  for (const plugin of old.plugins) baseline.set(plugin.id, plugin);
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
  if (baseline.has(plugin.id) && SEMVER_RE.test(plugin.version)) checkUpgrade(baseline.get(plugin.id), plugin);
  if (plugin.kind === 'docker-service') {
    checkDockerService(plugin);
    if (plugin.runtime !== undefined) {
      if (plugin.runtime?.server_url !== undefined || plugin.runtime?.server_sha256 !== undefined) {
        errors.push(plugin.id + ': docker-service cannot ship server.mjs');
      }
      checkRuntimeUrl(plugin, 'client');
    }
    continue;
  }
  if (plugin.kind !== 'runtime') continue;
  if (plugin.sdk_version === 5) checkSdk5Permissions(plugin);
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
