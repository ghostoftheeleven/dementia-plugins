import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const scriptPath = fileURLToPath(new URL('./check-catalog.mjs', import.meta.url));
const fixtureRoot = fileURLToPath(new URL('./fixtures/check-catalog/', import.meta.url));

function runValidator(fixture) {
  return spawnSync(process.execPath, [scriptPath], {
    cwd: path.join(fixtureRoot, fixture),
    encoding: 'utf8',
  });
}

test('accepts numeric schema_version 1', () => {
  const result = runValidator('schema-version-1');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /catalog\.json validation passed/);
});

const invalidFixtures = [
  ['schema-version-missing', /missing required schema_version; expected numeric value 1/],
  ['schema-version-string', /schema_version must be numeric value 1, got string "1"/],
  ['schema-version-unsupported', /unsupported schema_version 2; expected numeric value 1/],
];

for (const [fixture, expectedError] of invalidFixtures) {
  test(`rejects ${fixture.replaceAll('-', ' ')}`, () => {
    const result = runValidator(fixture);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, expectedError);
  });
}
