import type { Server } from '../../types';

export interface AwgFields {
  subnet: string;
  server_public_key: string | null;
  /** 1 — устаревший формат AmneziaWG 1.x, 3 — актуальный 3.x */
  awg_version: number;
  latest_awg_version: number;
  jc: number;
  jmin: number;
  jmax: number;
  s1: number;
  s2: number;
  s3: number | null;
  s4: number | null;
  /** Число или диапазон «a-b» */
  h1: string;
  h2: string;
  h3: string;
  h4: string;
  i1: string | null;
  i2: string | null;
  i3: string | null;
  i4: string | null;
  i5: string | null;
  header_protection_key: string | null;
  extra_params: Record<string, string>;
  /** Запасные UDP-порты ноды AmneziaWG: заданные и те, что сейчас пересылаются на ноде (только они выдаются в подписке) */
  extra_ports?: number[];
  extra_ports_active?: number[];
  extra_ports_error?: string | null;
  /** Версии ПО AmneziaWG на ноде (собираются фоновым опросом; у нод партнёра — null) */
  node_awg_go: string | null;
  node_awg_tools: string | null;
}

export interface AwgUpdate {
  subnet?: string;
  jc?: number;
  jmin?: number;
  jmax?: number;
  s1?: number;
  s2?: number;
  s3?: number | null;
  s4?: number | null;
  h1?: string;
  h2?: string;
  h3?: string;
  h4?: string;
  i1?: string | null;
  i2?: string | null;
  i3?: string | null;
  i4?: string | null;
  i5?: string | null;
  header_protection_key?: string | null;
}

export interface ScanResult {
  found: boolean;
  message: string;
  containers: { name: string; image: string; running: boolean; managedBy: string }[];
  adopted?: {
    container: string;
    managedBy: string;
    awgVersion: number;
    port: number;
    subnet: string;
    importedPeers: number;
    skippedPeers: number;
  };
  server: Server;
}

export interface AmneziaImportResult {
  key: string;
  name?: string;
  serverId?: number;
  status: 'adopted' | 'needs_install' | 'ssh_error' | 'exists' | 'invalid';
  message: string;
  importedPeers?: number;
}
