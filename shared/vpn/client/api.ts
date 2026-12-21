import type { Client, NodeProtocol, QrCodeData, Server, Partner, PartnerClient, PartnerAuditEntry, RemotePanel } from '../../types';
import { API_BASE, errorMessage, fetchWithAuth, json, request } from '../../api/client';
import { providerApi as amneziaApi } from '../amneziawg/api';
import { providerApi as realityApi } from '../vless-reality/api';
import { defaultProvider, providerFor } from './providers';

export interface SyncJob {
  id: number;
  actor: string;
  created_at: string;
  finished_at: string | null;
  items: { server_id: number; state: 'queued' | 'running' | 'failed' | 'done' | 'cancelled'; error: string | null }[];
}

export const vpnApi = {
  cancelSync: (id: number) => request<{cancelled: number}>(`${API_BASE}/servers/operations/${id}/cancel`, { method: 'POST' }, 'Не удалось отменить очередь'),
  getSyncJobs(): Promise<SyncJob[]> {
    return request(`${API_BASE}/servers/operations`, {}, 'Ошибка загрузки операций');
  },
  enqueueSync(server_ids: number[]): Promise<{ id: number }> {
    return request(`${API_BASE}/servers/operations`, { method: 'POST', ...json({ server_ids }) }, 'Не удалось начать синхронизацию');
  },
  ...amneziaApi,
  ...realityApi,
  // Партнёрский доступ: выданные доступы к своим нодам
  getPartners(): Promise<Partner[]> {
    return request(`${API_BASE}/partners`, {}, 'Ошибка загрузки партнёров');
  },

  createPartner(data: {
    name: string;
    node_ids: number[];
    max_clients: number;
    traffic_limit: number;
    expire_at: string | null;
  }): Promise<{ partner: Partner; token: string; connect_string: string }> {
    return request(`${API_BASE}/partners`, { method: 'POST', ...json(data) }, 'Ошибка создания доступа');
  },

  updatePartner(
    id: number,
    data: Partial<{ name: string; node_ids: number[]; max_clients: number; traffic_limit: number; expire_at: string | null; enabled: boolean }>
  ): Promise<Partner> {
    return request(`${API_BASE}/partners/${id}`, { method: 'PUT', ...json(data) }, 'Ошибка обновления доступа');
  },

  regeneratePartnerToken(id: number): Promise<{ partner: Partner; token: string; connect_string: string }> {
    return request(`${API_BASE}/partners/${id}/regenerate-token`, { method: 'POST' }, 'Ошибка перевыпуска токена');
  },

  async deletePartner(id: number): Promise<void> {
    await request(`${API_BASE}/partners/${id}`, { method: 'DELETE' }, 'Ошибка удаления доступа');
  },

  getPartnerClients(id: number): Promise<PartnerClient[]> {
    return request(`${API_BASE}/partners/${id}/clients`, {}, 'Ошибка загрузки клиентов партнёра');
  },

  getPartnerAudit(id: number): Promise<PartnerAuditEntry[]> {
    return request(`${API_BASE}/partners/${id}/audit`, {}, 'Ошибка загрузки журнала');
  },

  // Партнёрский доступ: подключённые панели партнёров
  getRemotePanels(): Promise<RemotePanel[]> {
    return request(`${API_BASE}/remote-panels`, {}, 'Ошибка загрузки панелей партнёров');
  },

  connectRemotePanel(connectString: string, name?: string): Promise<RemotePanel> {
    return request(`${API_BASE}/remote-panels`, { method: 'POST', ...json({ connect_string: connectString, name }) }, 'Ошибка подключения панели');
  },

  syncRemotePanel(id: number): Promise<RemotePanel> {
    return request(`${API_BASE}/remote-panels/${id}/sync`, { method: 'POST' }, 'Ошибка синхронизации');
  },

  disconnectRemotePanel(id: number): Promise<{ success: boolean; remoteCleanup: boolean }> {
    return request(`${API_BASE}/remote-panels/${id}`, { method: 'DELETE' }, 'Ошибка отключения панели');
  },

  randomizeParams(id: number): Promise<Server> {
    return request(`${API_BASE}/servers/${id}/randomize-params`, { method: 'POST' }, 'Ошибка рандомизации параметров');
  },

  async syncServer(id: number): Promise<{ success: boolean; error?: string }> {
    const res = await fetchWithAuth(`${API_BASE}/servers/${id}/sync`, { method: 'POST' });
    if (res.ok) return res.json();
    return { success: false, error: await errorMessage(res, 'Ошибка синхронизации') };
  },

  async applyServer(id: number): Promise<{ success: boolean; error?: string }> {
    const res = await fetchWithAuth(`${API_BASE}/servers/${id}/apply`, { method: 'POST' });
    if (res.ok) return res.json();
    return { success: false, error: await errorMessage(res, 'Ошибка применения параметров') };
  },

  // Standalone Clients
  getClients(serverId: number): Promise<Client[]> {
    return request(`${API_BASE}/servers/${serverId}/clients`, {}, 'Ошибка загрузки клиентов');
  },

  createClient(serverId: number, name?: string): Promise<Client> {
    return request(`${API_BASE}/servers/${serverId}/clients`, { method: 'POST', ...json({ name }) }, 'Ошибка создания клиента');
  },

  updateClient(id: number, data: { name?: string; enabled?: number }): Promise<Client> {
    return request(`${API_BASE}/clients/${id}`, { method: 'PUT', ...json(data) }, 'Ошибка обновления клиента');
  },

  async deleteClient(id: number): Promise<void> {
    await request(`${API_BASE}/clients/${id}`, { method: 'DELETE' }, 'Ошибка удаления клиента');
  },

  getClientQr(id: number): Promise<QrCodeData> {
    return request(`${API_BASE}/clients/${id}/qrcode`, {}, 'Ошибка получения QR-кода');
  },

  /**
   * Скачивание конфигурации с заголовком Authorization (без токена в URL)
   */
  async downloadClientConfig(id: number, name: string, protocol: NodeProtocol = defaultProvider.protocol): Promise<void> {
    const res = await fetchWithAuth(`${API_BASE}/clients/${id}/config`);
    if (!res.ok) throw new Error(await errorMessage(res, 'Ошибка скачивания конфигурации'));
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${name.replace(/[\\/:*?"<>|]/g, '_')}.${providerFor(protocol).extension}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};
