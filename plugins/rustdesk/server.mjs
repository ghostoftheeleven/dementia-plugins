/**
 * RustDesk Server — внешний серверный ESM-модуль плагина для Dementia Panel Runtime v1.
 * Монтируется на /api/p/rustdesk при установке плагина из каталога.
 */

export function register(ctx) {
  const { router, db, asyncHandler, HttpError, parseId, ssh, events, live } = ctx;

  // Список локальных серверов и краткое состояние RustDesk
  router.get('/servers', asyncHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT id, name, host, status, rustdesk_public_key, rustdesk_relay_host
      FROM servers
      WHERE remote_panel_id IS NULL
      ORDER BY id ASC
    `).all();
    res.json({ servers: rows });
  }));

  // Проверка статуса контейнеров hbbs/hbbr по SSH
  router.get('/servers/:id/status', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
    if (!server) throw new HttpError(404, 'Сервер не найден');
    if (server.remote_panel_id) throw new HttpError(400, 'RustDesk доступен только на локальных нодах');

    const creds = ssh.getCredentials(server);
    const sudo = ssh.sudo(creds);
    const cmd = [
      `hbbs=$(${sudo}docker inspect -f '{{.State.Status}}' dementia-rustdesk-hbbs 2>/dev/null || echo missing)`,
      `hbbr=$(${sudo}docker inspect -f '{{.State.Status}}' dementia-rustdesk-hbbr 2>/dev/null || echo missing)`,
      `pub=$(${sudo}cat /opt/dementia-rustdesk/id_ed25519.pub 2>/dev/null || true)`,
      `printf '%s\n%s\n%s\n' "$hbbs" "$hbbr" "$pub"`,
    ].join('; ');

    const out = await ssh.runExclusive(id, () => ssh.executeCommand(creds, cmd, { timeoutMs: 20_000 }));
    const [hbbs = 'missing', hbbr = 'missing', rawKey = ''] = out.stdout.split('\n').map((s) => s.trim());
    const publicKey = rawKey || server.rustdesk_public_key || null;

    if (rawKey && rawKey !== server.rustdesk_public_key) {
      db.prepare('UPDATE servers SET rustdesk_public_key = ? WHERE id = ?').run(rawKey, id);
      live.notify(['servers']);
    }

    const status =
      hbbs === 'running' && hbbr === 'running'
        ? 'running'
        : hbbs === 'missing' && hbbr === 'missing'
          ? 'not_installed'
          : 'degraded';

    res.json({
      status,
      hbbs,
      hbbr,
      id_server: server.host,
      relay_server: `${server.host}:21117`,
      public_key: publicKey,
    });
  }));

  // Удаление контейнеров RustDesk с ноды
  router.delete('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
    if (!server) throw new HttpError(404, 'Сервер не найден');
    if (server.remote_panel_id) throw new HttpError(400, 'RustDesk доступен только на локальных нодах');

    const creds = ssh.getCredentials(server);
    const sudo = ssh.sudo(creds);
    await ssh.runExclusive(id, async () => {
      await ssh.executeCommand(
        creds,
        `${sudo}docker rm -f dementia-rustdesk-hbbs dementia-rustdesk-hbbr >/dev/null 2>&1 || true`,
        { timeoutMs: 30_000 },
      );
      db.prepare('UPDATE servers SET rustdesk_public_key = NULL, rustdesk_relay_host = NULL WHERE id = ?').run(id);
    });
    events.log('info', 'rustdesk.removed', `RustDesk Server удалён с ноды «${server.name}»`, { kind: 'server', id });
    live.notify(['servers']);
    res.json({ success: true });
  }));
}
