import type { ServerStatus } from '../../types';
import type { AwgFields, AwgUpdate } from '../amneziawg/types';
import type { RealityFields, RealityUpdate } from '../vless-reality/types';
import type { providers } from './providers';

export type NodeProtocol = typeof providers[number]['protocol'];

export interface ProtocolFields extends AwgFields, RealityFields {
  protocol: NodeProtocol;
  awg_port: number;
  deployed_port: number | null;
  managed_by: 'demension' | 'amnezia' | 'partner';
}
export interface ProtocolUpdate extends AwgUpdate, RealityUpdate {
  protocol?: NodeProtocol;
  awg_port?: number;
}
export interface BridgeDestination {
  awg_port: number;
}

export type { AmneziaImportResult, ScanResult } from '../amneziawg/types';
export type { CdnInput } from '../vless-reality/types';

export interface Subscriber {
  id: number;
  name: string;
  token: string;
  enabled: number;
  /** Лимит трафика в байтах (0 — без лимита) */
  traffic_limit: number;
  expire_at: string | null;
  created_at: string;
  /** Приостановлена из-за истечения срока или превышения лимита */
  suspended: boolean;
  expired: boolean;
  /** Отправлено пользователем (upload) */
  total_rx: number;
  /** Получено пользователем (download) */
  total_tx: number;
  traffic_used: number;
  peer_count: number;
  server_ids: number[];
  servers: {
    id: number;
    name: string;
    host: string;
    client_ip: string;
    enabled: number;
  }[];
  /** Страна пользователя (код ISO в нижнем регистре): по ней подписка выбирает мост; null — не задана */
  country: string | null;
  group_name?: string | null;
  tags?: string[];
  notes?: string;
  archived?: boolean;
  tariff_id?: number | null;
}

export interface SubscriberTariff {
  id: number;
  name: string;
  days: number | null;
  traffic_limit: number;
  description: string;
  sort_order: number;
  created_at: string;
}

export interface SubscriberLimitHistoryEntry {
  id: number;
  subscriber_id: number;
  actor: string;
  action: string;
  old_traffic_limit: number | null;
  new_traffic_limit: number | null;
  old_expire_at: string | null;
  new_expire_at: string | null;
  note: string | null;
  created_at: string;
}

export interface SubscriberWriteInput {
  name?: string;
  enabled?: number;
  server_ids?: number[];
  traffic_limit?: number;
  expire_at?: string | null;
  country?: string | null;
  group_name?: string | null;
  tags?: string[];
  notes?: string;
  tariff_id?: number | null;
  archived?: boolean;
}

export interface SubscriberTariffInput {
  name: string;
  days?: number | null;
  traffic_limit?: number;
  description?: string;
  sort_order?: number;
}

export interface Client {
  id: number;
  server_id: number;
  subscriber_id?: number | null;
  name: string;
  client_ip: string;
  client_public_key: string;
  preshared_key: string;
  enabled: number;
  /** Импортирован из существующей установки: приватный ключ неизвестен, конфиг недоступен */
  external: boolean;
  /** Создан панелью партнёра (на своей ноде) */
  partner_id?: number | null;
  partner_name?: string | null;
  /** Заблокирован владельцем ноды */
  owner_blocked: boolean;
  /** Нода партнёра: клиент ещё не создан у владельца */
  pending: boolean;
  /** Нода партнёра: 'blocked' — заблокирован владельцем, 'error: …' — ошибка создания */
  remote_state: string | null;
  /** Отправлено клиентом (upload) */
  total_rx: number;
  /** Получено клиентом (download) */
  total_tx: number;
  last_handshake: string | null;
  created_at: string;
}

export interface QrCodeData {
  qrcode: string;
  config: string;
  clientName: string;
}

export interface SubscriptionSettings {
  title: string;
  description: string;
  update_interval: number;
  remind_days?: number;
  remind_usage?: number;
  announce: string;
  announce_url: string;
  support_url: string;
  support_email: string;
  web_page_url: string;
  sort_order: '' | 'ping' | 'name' | 'none';
  hide_url: boolean;
  clash_auto: boolean;
}

/** «Напрямую, мимо VPN»: страны, домены и сети, трафик к которым идёт не через туннель */
export interface DirectRouting {
  enabled: boolean;
  countries: string[];
  domains: string[];
  cidrs: string[];
  /** Исключать сети из AllowedIPs конфигов AmneziaWG */
  awg: boolean;
  countries_status?: { country: string; networks: number; updated_at: string | null }[];
}

export interface SubscriptionServer {
  id: number;
  name: string;
  host: string;
  status: ServerStatus;
  sub_name: string | null;
  sub_order: number;
}

export interface PartnerUsage {
  clients: number;
  upload: number;
  download: number;
  used: number;
}

export interface Partner {
  id: number;
  name: string;
  token_hint: string;
  enabled: boolean;
  suspended: boolean;
  expired: boolean;
  max_clients: number;
  traffic_limit: number;
  expire_at: string | null;
  last_used_at: string | null;
  last_ip: string | null;
  created_at: string;
  node_ids: number[];
  usage: PartnerUsage;
}

export interface PartnerClient {
  id: number;
  server_id: number;
  server_name: string;
  name: string;
  client_ip: string;
  enabled: boolean;
  owner_blocked: boolean;
  total_rx: number;
  total_tx: number;
  last_handshake: string | null;
  created_at: string;
}

export interface PartnerAuditEntry {
  id: number;
  action: string;
  details: string | null;
  ip: string | null;
  created_at: string;
}

export interface RemotePanel {
  id: number;
  name: string;
  base_url: string;
  partner_name: string | null;
  status: 'pending' | 'online' | 'error' | 'revoked';
  limits: { max_clients: number; traffic_limit: number; expire_at: string | null; suspended: boolean; usage: PartnerUsage } | null;
  last_sync_at: string | null;
  last_error: string | null;
  node_count: number;
  client_count: number;
}

/** Проверка доступности нод из стран (check-host.net) */
