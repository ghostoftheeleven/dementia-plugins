import { CdnService } from '../../../services/cdn.service.js';
import { Router } from 'express';
import type { ServerRow } from '../../../db/types.js';
import { ProvisionService } from '../../../services/provision.service.js';
import { asyncHandler, HttpError, parseId } from '../../../utils/http.js';
import { pickVlessRealityTargets, generateVlessParamsWithProvider } from '../../../services/vless-protocol.service.js';
import { DEFAULT_VLESS_PORT, nodeProtocol, isValidDnsDomain, validateVlessParams, vlessParamsFromRow, vlessParamsToColumns, XRAY_CONF_PATH, XRAY_CONTAINER } from '../../../utils/vless-params.js';
import { getLocalServerOr404 } from '../../../routes/server-data.js';
import { selectServerWithCounts, serializeServer, validateNodePort } from '../../vpn/routes/server-store.js';

export function updateVlessParameters(server: ServerRow, body: Record<string, unknown>, updates: Record<string, unknown>) {
  let interfaceChanged = false;
  const reality = vlessParamsFromRow(server);
  const before = vlessParamsToColumns(reality);
  const supplied = Object.keys(before).filter((key) => body[key] !== undefined);
  if (supplied.length) {
    const next = Object.assign(reality, Object.fromEntries(supplied.map((key) => [key, body[key]])));
    const error = validateVlessParams(next);
    if (error) throw new HttpError(400, error);
    for (const [key, value] of Object.entries(vlessParamsToColumns(next))) {
      if (value !== before[key]) {
        updates[key] = value;
        interfaceChanged = true;
      }
    }
  }
  if (server.cdn_enabled && updates.awg_port !== undefined && Number(updates.awg_port) === Number(server.cdn_port)) {
    throw new HttpError(400, 'Этот порт занят входом через CDN — выберите другой');
  }
  return { interfaceChanged, paramColumns: before };
}

export function initializeVless(body: Record<string, unknown>, updates: Record<string, unknown>) {
  const vp = generateVlessParamsWithProvider();
  updates.preshared_key = null;
  updates.subnet = '';
  updates.awg_port = validateNodePort(body.awg_port ?? DEFAULT_VLESS_PORT, 'vless');
  updates.container_name = XRAY_CONTAINER;
  updates.conf_path = XRAY_CONF_PATH;
  Object.assign(updates, vlessParamsToColumns(vp));
}

export function randomizeVless(server: ServerRow) {
  const currentVless = vlessParamsFromRow(server);
  return vlessParamsToColumns({
    ...generateVlessParamsWithProvider(),
    xray_transport: currentVless.xray_transport,
    xhttp_mode: currentVless.xhttp_mode,
  });
}

export const vlessServerRoutes = Router();

// POST /:id/cdn { domain, port?, address?, origin_ip?, token?, email?, adoptExisting? } — вход через CDN Cloudflare для ноды VLESS
vlessServerRoutes.post('/:id/cdn', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  getLocalServerOr404(id);
  if (ProvisionService.isInstalling(id)) throw new HttpError(409, 'Дождитесь окончания установки');
  await CdnService.enable(id, req.body ?? {});
  res.json(serializeServer(selectServerWithCounts(id)));
}));

// DELETE /:id/cdn — выключить вход через CDN (A-запись в Cloudflare удаляется, сертификат сохраняется)
vlessServerRoutes.delete('/:id/cdn', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  getLocalServerOr404(id);
  const result = await CdnService.disable(id);
  res.json({ ...serializeServer(selectServerWithCounts(id)), ...(result.warning ? { warning: result.warning } : {}) });
}));

// POST /:id/reality-candidates — подбор сайта маскировки Reality с ноды
vlessServerRoutes.post('/:id/reality-candidates', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  const server = getLocalServerOr404(id);
  if (nodeProtocol(server) !== 'vless') {
    throw new HttpError(400, 'Подбор сайта маскировки доступен только для VLESS-нод');
  }

  let domain: string | undefined;
  if (req.body?.domain !== undefined && req.body?.domain !== null && req.body?.domain !== '') {
    const raw = String(req.body.domain).trim().toLowerCase();
    if (!isValidDnsDomain(raw)) {
      throw new HttpError(400, 'Укажите корректное доменное имя (без http://, IP и порта)');
    }
    domain = raw;
  }

  const result = await pickVlessRealityTargets(id, domain);
  if (!result || typeof result !== 'object' || !Array.isArray((result as { candidates?: unknown }).candidates)) {
    throw new HttpError(502, 'Плагин «VLESS Reality» вернул некорректный ответ подбора SNI');
  }
  res.json(result);
}));
