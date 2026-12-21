export interface RealityFields {
  /** Только для protocol = 'vless' */
  reality_sni?: string;
  reality_dest?: string;
  reality_short_ids?: string[];
  xray_flow?: 'xtls-rprx-vision' | '';
  xray_fingerprint?: string;
  xray_transport?: 'tcp' | 'xhttp';
  xhttp_path?: string;
  xhttp_mode?: 'auto' | 'packet-up' | 'stream-up' | 'stream-one';
  /** Вход через CDN Cloudflare (VLESS + XHTTP + TLS); приватный ключ сертификата сервер не отдаёт */
  cdn_enabled?: boolean;
  cdn_cert_ready?: boolean;
  cdn_domain?: string | null;
  cdn_port?: number | null;
  cdn_address?: string | null;
  cdn_expires_at?: string | null;
  cdn_error?: string | null;
}

export type RealityUpdate = Pick<RealityFields,
  'reality_sni' | 'reality_dest' | 'reality_short_ids' | 'xray_flow' | 'xray_fingerprint' |
  'xray_transport' | 'xhttp_path' | 'xhttp_mode'
>;

export interface CdnInput {
  domain: string;
  port: number;
  address?: string;
  origin_ip?: string;
  token?: string;
  email?: string;
}
