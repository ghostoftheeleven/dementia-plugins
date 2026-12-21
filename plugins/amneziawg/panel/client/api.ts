import type { AmneziaImportResult, NodeUpdateSettings, NodeUpdatesOverview, ScanResult, Server } from '../../types';
import { API_BASE, fetchWithAuth, json, request } from '../../api/client';

export const providerApi = {
  getNodeUpdates(): Promise<NodeUpdatesOverview> {
    return request(`${API_BASE}/node-updates`, {}, 'Ошибка загрузки обновлений нод');
  },
  saveNodeUpdateSettings(settings: NodeUpdateSettings): Promise<NodeUpdateSettings> {
    return request(`${API_BASE}/node-updates`, { method: 'PUT', ...json(settings) }, 'Ошибка сохранения расписания');
  },
  startNodeUpdates(mode: 'check' | 'update', server_ids?: number[]): Promise<{ started: boolean }> {
    return request(`${API_BASE}/node-updates/${mode}`, { method: 'POST', ...json({ server_ids }) }, 'Не удалось запустить обслуживание нод');
  },

  /** Запасные UDP-порты ноды AmneziaWG; на установленной ноде применяются сразу */
  updateServerExtraPorts(id: number, ports: number[]): Promise<Server> {
    return request(`${API_BASE}/servers/${id}/extra-ports`, { method: 'PUT', ...json({ ports }) }, 'Ошибка сохранения запасных портов');
  },

  /** Сигнатурный пакет I1 по пресету: quic и dns — для домена, stun — без него */
  awgSignature(preset: 'quic' | 'dns' | 'stun', domain: string): Promise<{ i1: string }> {
    return request(`${API_BASE}/servers/awg-signature`, { method: 'POST', ...json({ preset, domain }) }, 'Ошибка генерации пакета');
  },

  /**
   * Импорт серверов из AmneziaVPN по ключам полного доступа (vpn://…)
   */
  importAmneziaKeys(keys: string): Promise<{ results: AmneziaImportResult[] }> {
    return request(`${API_BASE}/servers/import-amnezia`, { method: 'POST', ...json({ keys }) }, 'Ошибка импорта из AmneziaVPN');
  },

  scanServer(id: number): Promise<ScanResult> {
    return request(`${API_BASE}/servers/${id}/scan`, { method: 'POST' }, 'Ошибка сканирования сервера');
  },

  async upgradeProtocol(id: number): Promise<{ success: boolean; error?: string; server: Server }> {
    const res = await fetchWithAuth(`${API_BASE}/servers/${id}/upgrade-protocol`, { method: 'POST' });
    const data = await res.json().catch(() => null);
    if (data?.server) return data;
    throw new Error(data?.error || `Ошибка перехода на новую версию протокола (HTTP ${res.status})`);
  },

};
