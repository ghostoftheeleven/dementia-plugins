/**
 * VLESS Reality — внешний серверный ESM-модуль плагина для Dementia Panel Runtime v1.
 * Монтируется на /api/p/vless-reality при установке/обновлении из dementia-plugins.
 */

const VLESS_CLIENTS = [
  { name: 'Hiddify', platforms: ['android', 'ios', 'windows', 'macos', 'linux'], format: 'singbox' },
  { name: 'Incy', platforms: ['android', 'ios', 'windows', 'macos', 'linux'], format: 'awg' },
  { name: 'FlClash / Clash Verge Rev', platforms: ['android', 'windows', 'macos', 'linux'], format: 'clash' },
  { name: 'v2rayNG', platforms: ['android'], format: 'v2ray' },
  { name: 'v2rayN', platforms: ['windows', 'linux', 'macos'], format: 'v2ray' },
  { name: 'Happ', platforms: ['ios', 'android', 'windows', 'macos'], format: 'v2ray' },
  { name: 'Streisand', platforms: ['ios'], format: 'v2ray' },
];

export function register(ctx) {
  const { router, db, asyncHandler } = ctx;

  // Список всех VLESS Reality нод с параметрами SNI, транспорта и Cloudflare CDN
  router.get('/nodes', asyncHandler(async (_req, res) => {
    const nodes = db.prepare(`
      SELECT id, name, host, awg_port AS port, status, reality_sni, xray_transport, cdn_enabled, cdn_domain, last_error
      FROM servers
      WHERE protocol = 'vless'
      ORDER BY id ASC
    `).all();
    res.json({
      plugin: ctx.pluginId,
      version: ctx.version,
      nodes,
    });
  }));

  // Справочник клиентов VLESS Reality
  router.get('/clients-guide', (_req, res) => {
    res.json({
      updated_at: '2026-12-02',
      version: ctx.version,
      clients: VLESS_CLIENTS,
    });
  });
}
