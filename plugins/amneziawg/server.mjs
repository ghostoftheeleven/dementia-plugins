/**
 * AmneziaWG — внешний серверный ESM-модуль плагина для Dementia Panel Runtime v1.
 * Монтируется на /api/p/amneziawg и регистрирует генератор подписок `singbox` (Hiddify)
 * через ctx.registerSubscriptionFormatter — обновления форматов не требуют релизов панели.
 */

const HEALTH_URL = 'https://www.gstatic.com/generate_204';
const HEALTH_TOLERANCE = 50;

const SINGBOX_EXTRA_KEYS = {
  ContentPaddingAddition: 'content_padding_addition',
  RekeyAfterTime: 'rekey_after_time',
  RekeyTimeout: 'rekey_timeout',
  RejectAfterTime: 'reject_after_time',
  KeepaliveTimeout: 'keepalive_timeout',
  MaxHandshakeAttempts: 'max_handshake_attempts',
  RandomTrailers: 'random_trailers',
  DisableCookies: 'disable_cookies',
};

const AWG_CLIENTS = [
  {
    name: 'Incy',
    url: 'https://incy.cc',
    platforms: ['ios', 'android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (или JSON)',
    awg3: 'да (3.0 и 3.1)',
    note: 'Универсальный клиент для всех платформ (включая Android TV / Apple TV): понимает смешанные подписки AmneziaWG + VLESS и оформление.',
  },
  {
    name: 'Hiddify',
    url: 'https://hiddify.com',
    platforms: ['android', 'ios', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат Hiddify / sing-box определяется сам) или ?format=singbox',
    awg3: 'да (в свежем Hiddify / hiddify-sing-box v5)',
    note: 'Получает от плагина AmneziaWG профиль sing-box JSON (endpoints type: awg + VLESS Reality).',
  },
  {
    name: 'FlClash / FlClashX',
    url: 'https://github.com/chen08209/FlClash',
    platforms: ['android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
  {
    name: 'Clash Verge Rev',
    url: 'https://github.com/clash-verge-rev/clash-verge-rev',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
  {
    name: 'Clash Party (Mihomo Party)',
    url: 'https://github.com/mihomo-party-org/clash-party',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
  {
    name: 'Clash Meta for Android',
    url: 'https://github.com/MetaCubeX/ClashMetaForAndroid',
    platforms: ['android'],
    mode: 'subscription',
    link: 'Ссылка mihomo (?format=clash)',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
];

function cleanSingboxTag(name) {
  const probeSegmentRe = /^(?:[\u{1F1E6}-\u{1F1FF}]{2}\s*[✅❌⏳]\s*)+$/u;
  const parts = String(name || '')
    .split(' · ')
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !probeSegmentRe.test(part));
  return parts.join(' · ') || String(name || '').trim();
}

function buildHiddifySingbox(ctx, { entries, mtu, auto }) {
  const { paramsFromRow, buildSingboxOutbound } = ctx.helpers;
  const used = new Set(['proxy', 'auto', 'direct']);
  const endpoints = [];
  const vlessOutbounds = [];
  const tags = [];

  for (const { name, server, client } of entries) {
    const cleanName = cleanSingboxTag(name);
    let tag = cleanName;
    for (let i = 2; used.has(tag); i++) tag = `${cleanName} ${i}`;
    used.add(tag);
    tags.push(tag);

    if (server.protocol === 'vless') {
      vlessOutbounds.push(buildSingboxOutbound(server, client, tag));
      continue;
    }

    const p = paramsFromRow(server);
    const psk = client.preshared_key || server.preshared_key;
    const peer = {
      address: server.host,
      port: server.awg_port,
      public_key: server.server_public_key,
      ...(psk ? { preshared_key: psk } : {}),
      allowed_ips: ['0.0.0.0/0', '::/0'],
      persistent_keepalive_interval: 25,
    };
    const awg = {
      jc: p.jc,
      jmin: p.jmin,
      jmax: p.jmax,
      s1: p.s1,
      s2: p.s2,
      ...(p.s3 !== null ? { s3: p.s3 } : {}),
      ...(p.s4 !== null ? { s4: p.s4 } : {}),
      h1: String(p.h1),
      h2: String(p.h2),
      h3: String(p.h3),
      h4: String(p.h4),
    };
    for (const key of ['i1', 'i2', 'i3', 'i4', 'i5']) if (p[key]) awg[key] = p[key];
    if (p.header_protection_key) {
      const hpk = String(p.header_protection_key).trim();
      if (/^[0-9a-f]{64}$/i.test(hpk)) {
        awg.header_protection_key = hpk.toLowerCase();
      } else {
        const hex = Buffer.from(hpk, 'base64').toString('hex');
        if (hex.length === 64) awg.header_protection_key = hex;
      }
    }
    for (const [key, value] of Object.entries(p.extra_params || {})) {
      const sbKey = SINGBOX_EXTRA_KEYS[key];
      if (!sbKey) continue;
      if (sbKey === 'random_trailers' || sbKey === 'disable_cookies') {
        awg[sbKey] = /^(on|true)$/i.test(value);
      } else {
        awg[sbKey] = /^\d+$/.test(value) ? Number(value) : value;
      }
    }
    endpoints.push({
      type: 'awg',
      tag,
      mtu,
      mtu_discovery: false,
      address: [`${client.client_ip}/32`],
      private_key: client.client_private_key,
      awg,
      peers: [peer],
    });
  }

  const selector = auto && tags.length > 1
    ? { type: 'selector', tag: 'proxy', outbounds: ['auto', ...tags] }
    : { type: 'selector', tag: 'proxy', outbounds: tags.length ? tags : ['direct'] };
  const autoGroup = auto && tags.length > 1
    ? [{ type: 'urltest', tag: 'auto', outbounds: tags, url: HEALTH_URL, interval: '3m', idle_timeout: '30m', tolerance: HEALTH_TOLERANCE }]
    : [];

  return {
    contentType: 'application/json; charset=utf-8',
    ext: 'json',
    // Если в профиле только AmneziaWG-ноды (без IPv6), подсказываем Hiddify не тратить время на VerifyIPv6
    ...(endpoints.length > 0 && vlessOutbounds.length === 0 ? { headers: { 'ipv6-mode': 'ipv4_only' } } : {}),
    body: JSON.stringify(
      {
        ...(endpoints.length > 0 ? { endpoints } : {}),
        outbounds: [selector, ...autoGroup, ...vlessOutbounds, { type: 'direct', tag: 'direct' }],
      },
      null,
      2,
    ),
  };
}

export function register(ctx) {
  const { router, db, asyncHandler } = ctx;

  // Регистрируем внешний генератор sing-box JSON (Hiddify) — теперь обновляется только через плагин!
  if (typeof ctx.registerSubscriptionFormatter === 'function') {
    ctx.registerSubscriptionFormatter('singbox', (input) => buildHiddifySingbox(ctx, input));
  }

  // Сводка по AmneziaWG-нодам, подписчикам и мостам
  router.get('/summary', asyncHandler(async (_req, res) => {
    const nodes = db.prepare(`
      SELECT id, name, host, awg_port, status, awg_version, last_error
      FROM servers
      WHERE protocol IS NULL OR protocol = 'awg'
      ORDER BY id ASC
    `).all();
    const subscribersCount = db.prepare('SELECT COUNT(*) AS cnt FROM subscribers').get()?.cnt ?? 0;
    const bridgesCount = db.prepare('SELECT COUNT(*) AS cnt FROM bridges').get()?.cnt ?? 0;
    res.json({
      plugin: ctx.pluginId,
      version: ctx.version,
      nodes,
      subscribers_count: subscribersCount,
      bridges_count: bridgesCount,
    });
  }));

  // Актуальный справочник клиентов подписок AmneziaWG (обновляется прямо из dementia-plugins)
  router.get('/clients-guide', (_req, res) => {
    res.json({
      updated_at: '2026-12-02',
      version: ctx.version,
      clients: AWG_CLIENTS,
    });
  });
}
