// DataForge — полностью локальный конструктор преобразований данных.
// Все операции выполняются в браузере, включая чистые JS-реализации хэшей —
// инструмент работает даже на http://, где window.crypto.subtle недоступен.
import { esc, el, copyButton, toast } from '/static/app.js';

// ============================================================================
// Чистые JS-реализации хэшей (без WebCrypto — работают на http://)
// ============================================================================

function utf8Bytes(str) {
  return new TextEncoder().encode(str);
}
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
function hexToBytes(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}
function rotl32(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
function rotr32(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }

function md5(input) {
  const bytes = typeof input === 'string' ? utf8Bytes(input) : input;
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
  const S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const bitLen = bytes.length * 8;
  const paddedLen = (((bytes.length + 8) >> 6) + 1) << 6;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 8, bitLen >>> 0, true);
  dv.setUint32(paddedLen - 4, Math.floor(bitLen / 4294967296), true);
  for (let off = 0; off < paddedLen; off += 64) {
    const M = [];
    for (let i = 0; i < 16; i++) M[i] = dv.getUint32(off + i * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      const tmp = D;
      D = C;
      C = B;
      B = (B + rotl32((A + F + K[i] + M[g]) >>> 0, S[i])) >>> 0;
      A = tmp;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, a0, true); odv.setUint32(4, b0, true); odv.setUint32(8, c0, true); odv.setUint32(12, d0, true);
  return out;
}

function sha1(input) {
  const bytes = typeof input === 'string' ? utf8Bytes(input) : input;
  let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
  const bitLen = bytes.length * 8;
  const paddedLen = (((bytes.length + 8) >> 6) + 1) << 6;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 4294967296), false);
  const w = new Uint32Array(80);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
      else { f = b ^ c ^ d; k = 0xCA62C1D6; }
      const tmp = (rotl32(a, 5) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => odv.setUint32(i * 4, h, false));
  return out;
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

function sha256(input) {
  const bytes = typeof input === 'string' ? utf8Bytes(input) : input;
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const bitLen = bytes.length * 8;
  const paddedLen = (((bytes.length + 8) >> 6) + 1) << 6;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 4294967296), false);
  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  H.forEach((v, i) => odv.setUint32(i * 4, v, false));
  return out;
}

function hmacSha256(keyStr, message) {
  let key = utf8Bytes(keyStr);
  if (key.length > 64) key = sha256(key);
  const k = new Uint8Array(64);
  k.set(key);
  const ipad = new Uint8Array(64), opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
  const msg = typeof message === 'string' ? utf8Bytes(message) : message;
  const inner = new Uint8Array(64 + msg.length);
  inner.set(ipad); inner.set(msg, 64);
  const innerHash = sha256(inner);
  const outer = new Uint8Array(64 + 32);
  outer.set(opad); outer.set(innerHash, 64);
  return sha256(outer);
}

// ============================================================================
// Кодировки
// ============================================================================

function b64encode(str) { return btoa(unescape(encodeURIComponent(str))); }
function b64decode(str) {
  const clean = str.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  return decodeURIComponent(escape(atob(clean)));
}

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(str) {
  const bytes = utf8Bytes(str);
  let bits = 0, value = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32_ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  while (out.length % 8 !== 0) out += '=';
  return out;
}
function base32Decode(str) {
  const clean = str.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Некорректный символ Base32');
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new TextDecoder().decode(new Uint8Array(out));
}

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Encode(str) {
  const bytes = utf8Bytes(str);
  if (!bytes.length) return '';
  const digits = [0];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      const x = digits[i] * 256 + carry;
      digits[i] = x % 58;
      carry = Math.floor(x / 58);
    }
    while (carry) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
  }
  let out = '';
  for (const byte of bytes) { if (byte === 0) out += '1'; else break; }
  return out + digits.reverse().map((d) => B58_ALPHABET[d]).join('');
}
function base58Decode(str) {
  if (!str.length) return '';
  const bytes = [0];
  for (const ch of str) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Некорректный символ Base58');
    let carry = idx;
    for (let i = 0; i < bytes.length; i++) {
      const x = bytes[i] * 58 + carry;
      bytes[i] = x & 0xff;
      carry = x >> 8;
    }
    while (carry) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  let zeros = '';
  for (const ch of str) { if (ch === '1') zeros += '\0'; else break; }
  return zeros + new TextDecoder().decode(new Uint8Array(bytes.reverse()));
}

// ============================================================================
// Шифры (учебные/старые — для анализа, не для защиты)
// ============================================================================

function rot13(str) {
  return str.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}
function caesar(str, shift) {
  shift = ((shift % 26) + 26) % 26;
  return str.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + shift) % 26) + base);
  });
}
function xorBytes(data, key) {
  const input = typeof data === 'string' ? utf8Bytes(data) : data;
  const keyBytes = typeof key === 'string' ? utf8Bytes(key) : key;
  if (!keyBytes.length) throw new Error('Ключ XOR не может быть пустым');
  const out = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i++) out[i] = input[i] ^ keyBytes[i % keyBytes.length];
  return out;
}
function rc4(key, data) {
  const keyBytes = utf8Bytes(key);
  if (!keyBytes.length) throw new Error('Ключ RC4 не может быть пустым');
  const input = typeof data === 'string' ? utf8Bytes(data) : data;
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) { j = (j + s[i] + keyBytes[i % keyBytes.length]) & 255; [s[i], s[j]] = [s[j], s[i]]; }
  const out = new Uint8Array(input.length);
  let a = 0, b = 0;
  for (let n = 0; n < input.length; n++) {
    a = (a + 1) & 255; b = (b + s[a]) & 255;
    [s[a], s[b]] = [s[b], s[a]];
    out[n] = input[n] ^ s[(s[a] + s[b]) & 255];
  }
  return out;
}
function vigenere(str, key, decode = false) {
  if (!key) throw new Error('Ключ не может быть пустым');
  const shifts = Array.from(key.toLowerCase(), (c) => c.charCodeAt(0) - 97);
  let ki = 0;
  return str.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    const shift = decode ? (26 - shifts[ki % shifts.length]) % 26 : shifts[ki % shifts.length];
    ki++;
    return String.fromCharCode(((c.charCodeAt(0) - base + shift) % 26) + base);
  });
}

// ============================================================================
// Анализ и извлечение
// ============================================================================

function entropy(str) {
  const bytes = utf8Bytes(str);
  if (!bytes.length) return '0.000';
  const freq = new Uint32Array(256);
  for (const b of bytes) freq[b]++;
  let h = 0;
  for (const f of freq) {
    if (!f) continue;
    const p = f / bytes.length;
    h -= p * Math.log2(p);
  }
  return h.toFixed(3);
}

function extractIocs(str) {
  const urls = str.match(/https?:\/\/[^\s<>"')\]]+/gi) || [];
  const ips = str.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  const domains = str.match(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b/g) || [];
  const emails = str.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g) || [];
  const hashes = str.match(/\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b/g) || [];
  const uniq = (arr) => [...new Set(arr)];
  const sections = [
    ['URL', uniq(urls)], ['IPv4', uniq(ips)], ['Домены', uniq(domains)],
    ['Email', uniq(emails)], ['Хэши (MD5/SHA-1/SHA-256)', uniq(hashes)],
  ].filter(([, items]) => items.length);
  if (!sections.length) return '(индикаторы не найдены)';
  return sections.map(([title, items]) => `## ${title} (${items.length})\n${items.join('\n')}`).join('\n\n');
}

function defang(str) {
  return str
    .replace(/:\/\//g, '[:]//')
    .replace(/\./g, '[.]')
    .replace(/http/gi, (m) => 'hxxp' + m.slice(4))
    .replace(/@/g, '[@]');
}
function refang(str) {
  return str
    .replace(/\[:\]\/\//g, '://')
    .replace(/\[\.\]/g, '.')
    .replace(/hxxp/gi, 'http')
    .replace(/\[@\]/g, '@');
}

function jwtDecode(str) {
  const token = str.trim().replace(/^Bearer\s+/i, '');
  const parts = token.split('.');
  if (parts.length < 2) throw new Error('Не похоже на JWT (ожидается header.payload.signature)');
  const header = JSON.parse(b64decode(parts[0]));
  const payload = JSON.parse(b64decode(parts[1]));
  const fmt = (obj) => {
    const copy = { ...obj };
    for (const key of ['iat', 'exp', 'nbf']) {
      if (copy[key]) copy[`${key}_iso`] = new Date(copy[key] * 1000).toISOString();
    }
    return copy;
  };
  const exp = payload.exp ? payload.exp * 1000 - Date.now() : null;
  return JSON.stringify({
    header: fmt(header),
    payload: fmt(payload),
    signature: parts[2] ? `${parts[2].slice(0, 24)}… (${parts[2].length} символов)` : '(отсутствует)',
    expired: exp != null ? exp < 0 : null,
  }, null, 2);
}

async function gzipOp(str, mode) {
  if (typeof CompressionStream === 'undefined') {
    throw new Error('CompressionStream не поддерживается этим браузером — используйте актуальные Chrome/Firefox/Safari');
  }
  if (mode === 'compress' || mode === 'deflate') {
    const fmt = mode === 'compress' ? 'gzip' : 'deflate';
    const cs = new CompressionStream(fmt);
    const stream = new Blob([utf8Bytes(str)]).stream().pipeThrough(cs);
    const buf = await new Response(stream).arrayBuffer();
    return btoa(String.fromCharCode(...new Uint8Array(buf)));
  }
  const fmt = mode === 'decompress' ? 'gzip' : 'deflate-raw';
  let bytes;
  try { bytes = Uint8Array.from(atob(str.replace(/\s+/g, '')), (c) => c.charCodeAt(0)); }
  catch { throw new Error('Вход для распаковки должен быть в Base64'); }
  const ds = new DecompressionStream(fmt);
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  const buf = await new Response(stream).arrayBuffer();
  return new TextDecoder().decode(buf);
}

// ============================================================================
// Реестр операций
// ============================================================================

const OPERATIONS = [
  { id: 'b64encode', name: 'Base64 encode', cat: 'Encoding', fn: (s) => b64encode(s) },
  { id: 'b64decode', name: 'Base64 decode', cat: 'Encoding', fn: (s) => b64decode(s) },
  { id: 'b32encode', name: 'Base32 encode', cat: 'Encoding', fn: (s) => base32Encode(s) },
  { id: 'b32decode', name: 'Base32 decode', cat: 'Encoding', fn: (s) => base32Decode(s) },
  { id: 'b58encode', name: 'Base58 encode', cat: 'Encoding', fn: (s) => base58Encode(s) },
  { id: 'b58decode', name: 'Base58 decode', cat: 'Encoding', fn: (s) => base58Decode(s) },
  { id: 'hexencode', name: 'To Hex', cat: 'Encoding', fn: (s) => bytesToHex(utf8Bytes(s)) },
  { id: 'hexdecode', name: 'From Hex', cat: 'Encoding', fn: (s) => new TextDecoder().decode(hexToBytes(s)) },
  { id: 'binencode', name: 'To Binary', cat: 'Encoding', fn: (s) => Array.from(utf8Bytes(s), (b) => b.toString(2).padStart(8, '0')).join(' ') },
  { id: 'bindecode', name: 'From Binary', cat: 'Encoding', fn: (s) => new TextDecoder().decode(new Uint8Array(s.trim().split(/\s+/).map((b) => parseInt(b, 2)))) },
  { id: 'urlencode', name: 'URL encode', cat: 'Encoding', fn: (s) => encodeURIComponent(s) },
  { id: 'urldecode', name: 'URL decode', cat: 'Encoding', fn: (s) => decodeURIComponent(s) },
  { id: 'htmlencode', name: 'HTML entities encode', cat: 'Encoding', fn: (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])) },
  { id: 'htmldecode', name: 'HTML entities decode', cat: 'Encoding', fn: (s) => { const t = document.createElement('textarea'); t.innerHTML = s; return t.value; } },
  { id: 'uescape', name: 'Unicode escape (\\uXXXX)', cat: 'Encoding', fn: (s) => Array.from(s, (c) => c.charCodeAt(0) > 127 ? '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0') : c).join('') },
  { id: 'uunescape', name: 'Unicode unescape', cat: 'Encoding', fn: (s) => s.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))) },

  { id: 'md5', name: 'MD5', cat: 'Hashing', fn: (s) => bytesToHex(md5(s)) },
  { id: 'sha1', name: 'SHA-1', cat: 'Hashing', fn: (s) => bytesToHex(sha1(s)) },
  { id: 'sha256', name: 'SHA-256', cat: 'Hashing', fn: (s) => bytesToHex(sha256(s)) },
  { id: 'hmac256', name: 'HMAC-SHA256', cat: 'Hashing', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => bytesToHex(hmacSha256(p.key || '', s)) },

  { id: 'rot13', name: 'ROT13', cat: 'Cipher', fn: (s) => rot13(s) },
  { id: 'caesar', name: 'Caesar shift', cat: 'Cipher', params: [{ key: 'shift', label: 'Сдвиг', def: '3' }], fn: (s, p) => caesar(s, parseInt(p.shift || '3', 10)) },
  { id: 'xorhex', name: 'XOR (hex out)', cat: 'Cipher', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => bytesToHex(xorBytes(s, p.key || '')) },
  { id: 'xortext', name: 'XOR (text out)', cat: 'Cipher', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => new TextDecoder().decode(xorBytes(s, p.key || '')) },
  { id: 'xorin', name: 'XOR hex input', cat: 'Cipher', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => new TextDecoder().decode(xorBytes(hexToBytes(s), p.key || '')) },
  { id: 'rc4', name: 'RC4 (hex out)', cat: 'Cipher', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => bytesToHex(rc4(p.key || '', s)) },
  { id: 'rc4dec', name: 'RC4 decrypt hex', cat: 'Cipher', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => new TextDecoder().decode(rc4(p.key || '', hexToBytes(s))) },
  { id: 'vigenc', name: 'Vigenere encode', cat: 'Cipher', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => vigenere(s, p.key || '', false) },
  { id: 'vigdec', name: 'Vigenere decode', cat: 'Cipher', params: [{ key: 'key', label: 'Ключ' }], fn: (s, p) => vigenere(s, p.key || '', true) },

  { id: 'gzip', name: 'Gzip compress (→base64)', cat: 'Compression', async: true, fn: (s) => gzipOp(s, 'compress') },
  { id: 'gunzip', name: 'Gunzip (base64→)', cat: 'Compression', async: true, fn: (s) => gzipOp(s, 'decompress') },
  { id: 'deflate', name: 'Deflate compress (→base64)', cat: 'Compression', async: true, fn: (s) => gzipOp(s, 'deflate') },
  { id: 'inflate', name: 'Inflate (base64→)', cat: 'Compression', async: true, fn: (s) => gzipOp(s, 'inflate') },

  { id: 'upper', name: 'UPPERCASE', cat: 'String/Text', fn: (s) => s.toUpperCase() },
  { id: 'lower', name: 'lowercase', cat: 'String/Text', fn: (s) => s.toLowerCase() },
  { id: 'reverse', name: 'Reverse', cat: 'String/Text', fn: (s) => Array.from(s).reverse().join('') },
  { id: 'trim', name: 'Trim lines', cat: 'String/Text', fn: (s) => s.split('\n').map((l) => l.trim()).join('\n') },
  { id: 'unique', name: 'Unique lines', cat: 'String/Text', fn: (s) => [...new Set(s.split('\n'))].join('\n') },
  { id: 'sortlines', name: 'Sort lines', cat: 'String/Text', fn: (s) => s.split('\n').sort().join('\n') },
  { id: 'count', name: 'Count chars/lines', cat: 'String/Text', fn: (s) => `Символов: ${s.length}\nСтрок: ${s.split('\n').length}\nБайт (UTF-8): ${utf8Bytes(s).length}` },

  { id: 'ioc', name: 'Extract IOCs', cat: 'Extractors & IOC', fn: (s) => extractIocs(s) },
  { id: 'defang', name: 'Defang', cat: 'Extractors & IOC', fn: (s) => defang(s) },
  { id: 'refang', name: 'Refang', cat: 'Extractors & IOC', fn: (s) => refang(s) },
  { id: 'regex', name: 'Regex extract', cat: 'Extractors & IOC', params: [{ key: 'pattern', label: 'Regex', def: '\\b\\w+@\\w+\\.\\w+\\b' }], fn: (s, p) => { const rx = new RegExp(p.pattern || '', 'gi'); return (s.match(rx) || []).join('\n') || '(совпадений нет)'; } },
  { id: 'jwt', name: 'JWT decode', cat: 'Analysis', fn: (s) => jwtDecode(s) },
  { id: 'entropy', name: 'Entropy (бит/байт)', cat: 'Analysis', fn: (s) => entropy(s) },
  { id: 'jsonpretty', name: 'JSON pretty', cat: 'Analysis', fn: (s) => JSON.stringify(JSON.parse(s), null, 2) },
  { id: 'jsonminify', name: 'JSON minify', cat: 'Analysis', fn: (s) => JSON.stringify(JSON.parse(s)) },
];

const PRESETS = [
  { name: 'Base64 декод', steps: ['b64decode'] },
  { name: 'Hex → Base64', steps: ['hexdecode', 'b64encode'] },
  { name: 'Base64 → Gunzip', steps: ['gunzip'] },
  { name: 'URL → Base64 фишинг', steps: ['urldecode', 'b64decode'] },
  { name: 'SHA-256 хэш', steps: ['sha256'] },
  { name: 'Hex → XOR', steps: ['xorin'] },
];

// ============================================================================
// UI
// ============================================================================

export async function render(page) {
  const state = { steps: [], auto: true };

  page.appendChild(el(`<div class="card">
    <h2>DataForge</h2>
    <p class="sub">Локальный конструктор преобразований данных (аналог CyberChef). <strong>Все операции выполняются только в браузере</strong> — ввод никуда не отправляется. Хэши реализованы на чистом JS и работают даже по http://.</p>
    <div class="chip-row" id="presets"></div>
  </div>`));

  const layout = el(`<div class="grid" style="grid-template-columns:230px 1fr;gap:12px">
    <div class="card" style="margin:0;max-height:70vh;overflow-y:auto">
      <input type="text" id="op-search" placeholder="Поиск операции…" style="margin-bottom:8px">
      <div id="op-list"></div>
    </div>
    <div>
      <div class="card" style="margin-bottom:12px">
        <div class="row" style="justify-content:space-between">
          <h2 style="margin:0">Рецепт</h2>
          <label style="font-size:12px;color:var(--muted);display:flex;gap:6px;align-items:center;cursor:pointer">
            <input type="checkbox" id="auto-bake" checked style="width:auto"> Auto-bake
          </label>
        </div>
        <div id="steps" style="margin-top:8px"></div>
        <div class="row" style="margin-top:8px">
          <button type="button" class="sec sm" id="bake">Выполнить</button>
          <button type="button" class="ghost sm" id="swap">⇅ Поменять ввод/вывод</button>
          <button type="button" class="ghost sm" id="clear">Очистить рецепт</button>
        </div>
      </div>
      <div class="card" style="margin-bottom:12px">
        <label class="lbl">Ввод</label>
        <textarea id="input" rows="6" placeholder="Данные для обработки…"></textarea>
      </div>
      <div class="card">
        <div class="row" style="justify-content:space-between">
          <label class="lbl" style="margin:0">Вывод</label>
          <span id="out-actions"></span>
        </div>
        <textarea id="output" rows="8" readonly style="margin-top:6px"></textarea>
        <div id="bake-error" style="color:var(--bad);font-size:12px;margin-top:6px"></div>
      </div>
    </div>
  </div>`);
  page.appendChild(layout);

  // Пресеты
  const presetsBox = page.querySelector('#presets');
  presetsBox.appendChild(el('<span class="sub" style="align-self:center">Пресеты:</span>'));
  for (const preset of PRESETS) {
    const btn = el(`<button type="button" class="ghost sm">${esc(preset.name)}</button>`);
    btn.onclick = () => {
      state.steps = preset.steps.map((id) => {
        const op = OPERATIONS.find((o) => o.id === id);
        return { id, params: Object.fromEntries((op.params || []).map((p) => [p.key, p.def || ''])) };
      });
      renderSteps();
      bake();
    };
    presetsBox.appendChild(btn);
  }

  // Список операций по категориям
  const opList = page.querySelector('#op-list');
  function renderOps(filter = '') {
    opList.innerHTML = '';
    const cats = [...new Set(OPERATIONS.map((o) => o.cat))];
    for (const cat of cats) {
      const ops = OPERATIONS.filter((o) => o.cat === cat && (!filter || o.name.toLowerCase().includes(filter)));
      if (!ops.length) continue;
      opList.appendChild(el(`<div class="lbl" style="margin-top:8px">${esc(cat)}</div>`));
      for (const op of ops) {
        const item = el(`<div class="nav-item" style="padding:5px 8px;font-size:12px">${esc(op.name)}</div>`);
        item.onclick = () => {
          state.steps.push({ id: op.id, params: Object.fromEntries((op.params || []).map((p) => [p.key, p.def || ''])) });
          renderSteps();
          bake();
        };
        opList.appendChild(item);
      }
    }
  }
  renderOps();
  page.querySelector('#op-search').oninput = (e) => renderOps(e.target.value.toLowerCase());

  // Рецепт
  const stepsBox = page.querySelector('#steps');
  function renderSteps() {
    stepsBox.innerHTML = '';
    if (!state.steps.length) {
      stepsBox.innerHTML = '<div class="empty-note">Рецепт пуст — кликните операцию слева или выберите пресет.</div>';
      return;
    }
    state.steps.forEach((step, idx) => {
      const op = OPERATIONS.find((o) => o.id === step.id);
      const row = el(`<div class="row" style="background:var(--bg-paper);border:1px solid var(--line);border-radius:8px;padding:6px 8px;margin-bottom:6px;flex-wrap:nowrap">
        <span class="mono" style="color:var(--faint);font-size:11px">${idx + 1}</span>
        <span class="grow" style="font-size:12.5px;font-weight:550">${esc(op.name)}</span>
      </div>`);
      const controls = el('<span style="display:inline-flex;gap:2px"></span>');
      const mkBtn = (text, title, fn, disabled) => {
        const b = el(`<button type="button" class="ghost sm" style="padding:1px 7px" title="${title}" ${disabled ? 'disabled' : ''}>${text}</button>`);
        if (!disabled) b.onclick = fn;
        return b;
      };
      controls.appendChild(mkBtn('↑', 'Вверх', () => { [state.steps[idx - 1], state.steps[idx]] = [state.steps[idx], state.steps[idx - 1]]; renderSteps(); bake(); }, idx === 0));
      controls.appendChild(mkBtn('↓', 'Вниз', () => { [state.steps[idx + 1], state.steps[idx]] = [state.steps[idx], state.steps[idx + 1]]; renderSteps(); bake(); }, idx === state.steps.length - 1));
      controls.appendChild(mkBtn('✕', 'Удалить', () => { state.steps.splice(idx, 1); renderSteps(); bake(); }));
      row.appendChild(controls);
      stepsBox.appendChild(row);
      for (const param of op.params || []) {
        const inp = el(`<input type="text" placeholder="${esc(param.label)}" value="${esc(step.params[param.key] || '')}" style="margin:-2px 0 8px;font-size:12px">`);
        inp.oninput = () => { step.params[param.key] = inp.value; bake(); };
        stepsBox.appendChild(inp);
      }
    });
  }
  renderSteps();

  // Bake
  const inputEl = page.querySelector('#input');
  const outputEl = page.querySelector('#output');
  const errEl = page.querySelector('#bake-error');
  const outActions = page.querySelector('#out-actions');
  outActions.appendChild(copyButton(() => outputEl.value, 'Вывод скопирован'));

  async function bake() {
    if (!state.auto) return;
    errEl.textContent = '';
    let data = inputEl.value;
    try {
      for (const step of state.steps) {
        const op = OPERATIONS.find((o) => o.id === step.id);
        data = await op.fn(data, step.params);
      }
      outputEl.value = data;
    } catch (err) {
      errEl.textContent = err.message;
    }
  }
  page.querySelector('#auto-bake').onchange = (e) => { state.auto = e.target.checked; if (state.auto) bake(); };
  page.querySelector('#bake').onclick = async () => {
    errEl.textContent = '';
    let data = inputEl.value;
    try {
      for (const step of state.steps) {
        const op = OPERATIONS.find((o) => o.id === step.id);
        data = await op.fn(data, step.params);
      }
      outputEl.value = data;
      toast('Рецепт выполнен', 'ok');
    } catch (err) {
      errEl.textContent = err.message;
    }
  };
  page.querySelector('#swap').onclick = () => { inputEl.value = outputEl.value; bake(); };
  page.querySelector('#clear').onclick = () => { state.steps = []; renderSteps(); bake(); };
  inputEl.oninput = () => bake();
}
