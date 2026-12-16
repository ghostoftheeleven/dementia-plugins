import { isDeepStrictEqual } from 'node:util';

export const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:[-.]([a-zA-Z0-9]+(?:\.[a-zA-Z0-9]+)*))?$/;

// Match the panel's plugin-manifest comparator, including numeric prerelease identifiers.
export function compareVersions(left, right) {
  const a = SEMVER_RE.exec(left);
  const b = SEMVER_RE.exec(right);
  if (!a || !b) throw new Error(`Invalid plugin versions: ${left}, ${right}`);
  for (let i = 1; i <= 3; i++) {
    if (!Number.isSafeInteger(+a[i]) || !Number.isSafeInteger(+b[i])) throw new Error('Version component too large');
    if (+a[i] !== +b[i]) return +a[i] - +b[i];
  }
  if (!a[4] || !b[4]) return Number(!a[4]) - Number(!b[4]);
  const x = a[4].split('.');
  const y = b[4].split('.');
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] === y[i]) continue;
    const nx = /^\d+$/.test(x[i]);
    const ny = /^\d+$/.test(y[i]);
    if (nx !== ny) return nx ? -1 : 1;
    if (!nx) return x[i] < y[i] ? -1 : 1;
    if (BigInt(x[i]) !== BigInt(y[i])) return BigInt(x[i]) < BigInt(y[i]) ? -1 : 1;
  }
  return x.length - y.length;
}

export function checkUpgrade(previous, next) {
  if (!isDeepStrictEqual(previous, next) && compareVersions(next.version, previous.version) <= 0) {
    throw new Error(`${next.id}: версия ${next.version} должна быть выше ${previous.version}`);
  }
}
