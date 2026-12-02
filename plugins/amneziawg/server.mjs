/**
 * AmneziaWG — внешний серверный ESM-модуль плагина для Dementia Panel Runtime v1.
 * Монтируется на /api/p/amneziawg при установке/обновлении из dementia-plugins.
 */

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
    note: 'Получает от панели sing-box JSON (endpoints type: awg + VLESS Reality).',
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

export function register(ctx) {
  const { router, db, asyncHandler } = ctx;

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
