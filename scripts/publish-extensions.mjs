import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { compareVersions } from './plugin-version.mjs';
import { strict as assert } from 'node:assert';

const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const commit = git('rev-parse', 'HEAD');
assert.equal(git('status', '--porcelain'), '', 'Commit the release sources first');
const {version} = JSON.parse(readFileSync('package.json'));
if (existsSync('extensions.json')) {
  const prior = JSON.parse(readFileSync('extensions.json'));
  assert.ok(compareVersions(version, prior.version) > 0, 'Bump package.json version');
}
execFileSync(process.execPath, ['scripts/build-workers.mjs', '--check']);
const response = await fetch('https://codeload.github.com/ghostoftheeleven/velafall-plugins/tar.gz/' + commit,
  {redirect:'error', signal:AbortSignal.timeout(90000)});
assert.equal(response.status, 200);
const integrity = 'sha512-' + createHash('sha512').update(Buffer.from(await response.arrayBuffer())).digest('base64');
const workers = {};
for (const id of ['amneziawg', 'vless-reality', 'rustdesk', 'adguard-home', 'stalwart-mail', 'privatebin', 'librespeed', 'midnight-protocol', 'caddy-manager', 'sirena']) {
  workers[id] = createHash('sha256').update(execFileSync('git',['show',commit + ':plugins/' + id + '/worker.sh'])).digest('hex');
}
writeFileSync('extensions.json', JSON.stringify({abi:1, version, commit, integrity, workers},null,2) + '\n');
