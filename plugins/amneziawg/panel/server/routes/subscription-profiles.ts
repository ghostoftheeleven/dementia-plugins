import type { ServerRow } from '../../../db/types.js';
import type { ClashEntry } from '../../vpn/routes/subscription.js';
import { paramsFromRow } from '../../../utils/awg-params.js';

/** Названия доп. параметров AWG 3.x в amnezia-wg-option mihomo */
const MIHOMO_EXTRA_KEYS: Record<string, string> = {
  ContentPaddingAddition: 'content-padding-addition',
  RekeyAfterTime: 'rekey-after-time',
  RekeyTimeout: 'rekey-timeout',
  RejectAfterTime: 'reject-after-time',
  KeepaliveTimeout: 'keepalive-timeout',
  MaxHandshakeAttempts: 'max-handshake-attempts',
  RandomTrailers: 'random-trailers',
  DisableCookies: 'disable-cookies',
};

function mihomoValue(value: string): string | number | boolean {
  if (/^(on|true)$/i.test(value)) return true;
  if (/^(off|false)$/i.test(value)) return false;
  return /^\d+$/.test(value) ? Number(value) : value;
}

/**
 * amnezia-wg-option для mihomo: version 3 включает параметры AWG 3.x (S3/S4, диапазоны H, защиту заголовков)
 */
export function mihomoAmneziaOption(server: Partial<ServerRow>): Record<string, unknown> {
  const p = paramsFromRow(server);
  const option: Record<string, unknown> = { jc: p.jc, jmin: p.jmin, jmax: p.jmax, s1: p.s1, s2: p.s2 };
  if (p.awg_version === 3) option.version = 3;
  if (p.s3 !== null) option.s3 = p.s3;
  if (p.s4 !== null) option.s4 = p.s4;
  Object.assign(option, { h1: p.h1, h2: p.h2, h3: p.h3, h4: p.h4 });
  for (const key of ['i1', 'i2', 'i3', 'i4', 'i5'] as const) if (p[key]) option[key] = p[key];
  if (p.header_protection_key) option['header-protection-key'] = p.header_protection_key;
  for (const [key, value] of Object.entries(p.extra_params)) {
    if (MIHOMO_EXTRA_KEYS[key]) option[MIHOMO_EXTRA_KEYS[key]] = mihomoValue(value);
  }
  return option;
}

export function awgMihomoProxy(server: ClashEntry['server'], client: ClashEntry['client'], unique: string, dns: string[], mtu: number) {
  const psk = client.preshared_key || server.preshared_key;
  return {
    name: unique,
    type: 'wireguard',
    server: server.host,
    port: server.awg_port,
    ip: `${client.client_ip}/32`,
    'private-key': client.client_private_key,
    'public-key': server.server_public_key,
    // null в pre-shared-key ломает разбор профиля в mihomo — без ключа поле не добавляется
    ...(psk ? { 'pre-shared-key': psk } : {}),
    // ::/0 оставлен намеренно: IPv6-трафик клиента не должен идти мимо туннеля (утечка адреса)
    'allowed-ips': ['0.0.0.0/0', '::/0'],
    mtu,
    udp: true,
    dns,
    'remote-dns-resolve': true,
    'amnezia-wg-option': mihomoAmneziaOption(server),
  };
}

/** Названия доп. параметров AWG 3.x в AwgOptions (`hiddify-sing-box` option/awg.go) */
const SINGBOX_EXTRA_KEYS: Record<string, string> = {
  ContentPaddingAddition: 'content_padding_addition',
  RekeyAfterTime: 'rekey_after_time',
  RekeyTimeout: 'rekey_timeout',
  RejectAfterTime: 'reject_after_time',
  KeepaliveTimeout: 'keepalive_timeout',
  MaxHandshakeAttempts: 'max_handshake_attempts',
  RandomTrailers: 'random_trailers',
  DisableCookies: 'disable_cookies',
};

export function awgSingboxEndpoint(server: ClashEntry['server'], client: ClashEntry['client'], tag: string, mtu: number) {
  const p = paramsFromRow(server);
  const psk = client.preshared_key || server.preshared_key;
  const peer: Record<string, unknown> = {
    address: server.host,
    port: server.awg_port,
    public_key: server.server_public_key,
    // В hiddify-sing-box AwgPeerOptions тег именно preshared_key (без подчёркивания после pre)
    ...(psk ? { preshared_key: psk } : {}),
    allowed_ips: ['0.0.0.0/0', '::/0'],
    persistent_keepalive_interval: 25,
  };
  const awg: Record<string, unknown> = {
    jc: p.jc,
    jmin: p.jmin,
    jmax: p.jmax,
    s1: p.s1,
    s2: p.s2,
    ...(p.s3 !== null ? { s3: p.s3 } : {}),
    ...(p.s4 !== null ? { s4: p.s4 } : {}),
    // В hiddify-sing-box AwgOptions поля h1–h4 имеют тип string
    h1: String(p.h1),
    h2: String(p.h2),
    h3: String(p.h3),
    h4: String(p.h4),
  };
  for (const key of ['i1', 'i2', 'i3', 'i4', 'i5'] as const) if (p[key]) awg[key] = p[key];
  if (p.header_protection_key) {
    // hiddify-sing-box IPC требует 64 hex-символа (32 байта), а в БД ключ хранится в base64
    const hpk = p.header_protection_key.trim();
    if (/^[0-9a-f]{64}$/i.test(hpk)) {
      awg.header_protection_key = hpk.toLowerCase();
    } else {
      const hex = Buffer.from(hpk, 'base64').toString('hex');
      if (hex.length === 64) awg.header_protection_key = hex;
    }
  }
  for (const [key, value] of Object.entries(p.extra_params)) {
    const sbKey = SINGBOX_EXTRA_KEYS[key];
    if (!sbKey) continue;
    if (sbKey === 'random_trailers' || sbKey === 'disable_cookies') {
      awg[sbKey] = /^(on|true)$/i.test(value);
    } else {
      awg[sbKey] = /^\d+$/.test(value) ? Number(value) : value;
    }
  }
  return {
    type: 'awg',
    tag,
    mtu,
    mtu_discovery: false,
    address: [`${client.client_ip}/32`],
    private_key: client.client_private_key,
    awg,
    peers: [peer],
  };
}
