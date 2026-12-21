import type { CdnInput, Server, BridgeOperationResult } from '../../types';
import { API_BASE, json, request } from '../../api/client';

export const providerApi = {
  realityCandidates(id: number, domain?: string): Promise<{ candidates: { domain: string; latency_ms: number | null; suitable: boolean }[] }> {
    return request(
      `${API_BASE}/servers/${id}/reality-candidates`,
      { method: 'POST', ...json({ domain }) },
      'Ошибка проверки сайтов маскировки Reality'
    );
  },

  enableCdn(id: number, input: CdnInput): Promise<Server> {
    return request(`${API_BASE}/servers/${id}/cdn`, { method: 'POST', ...json(input) }, 'Не удалось включить вход через CDN');
  },

  disableCdn(id: number): Promise<Server & { warning?: string }> {
    return request(`${API_BASE}/servers/${id}/cdn`, { method: 'DELETE' }, 'Не удалось выключить вход через CDN');
  },

  setBridgeCascade(id: number, serverId: number, port: number | 'auto' | null, sni?: string): Promise<BridgeOperationResult> {
    return request(`${API_BASE}/bridges/${id}/links/${serverId}/cascade`, { method: 'PUT', ...json({ port, ...(sni ? { sni } : {}) }) }, 'Ошибка настройки каскада');
  },

};
