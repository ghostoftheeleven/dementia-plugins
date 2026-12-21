import crypto from 'node:crypto';
import { db, getSetting } from '../../../db/index.js';
import type { ClientRow, ServerRow } from '../../../db/types.js';
import { awgAllowedIps } from '../../../services/direct-routing.service.js';
import { allocateIp, formatEndpointHost, parseSubnet } from '../../../utils/net.js';
import {
  AwgParams,
  AwgVersion,
  generateAwgParams,
  paramsFromRow,
  renderAwgLines,
  validateAwgParams,
} from '../utils/awg-params.js';

export type { AwgParams } from '../utils/awg-params.js';

import { VpnKeyPair } from '../../vpn/services/key-pair.js';
export type { KeyPair } from '../../vpn/services/key-pair.js';

export interface ClientNetworkSettings {
  dns: string;
  mtu: number;
  /** AllowedIPs клиента: весь интернет, либо за вычетом «прямых» сетей (direct-routing.service) */
  allowedIps: string[];
}

export class AwgService extends VpnKeyPair {
  /**
   * Generate 32-byte random Pre-shared Key (PSK) in Base64
   */
  static generatePresharedKey(): string {
    return crypto.randomBytes(32).toString('base64');
  }

  /**
   * Randomized AmneziaWG obfuscation parameters (по умолчанию — актуальной версии протокола)
   */
  static generateRandomParams(version?: AwgVersion): AwgParams {
    return generateAwgParams(version);
  }

  /**
   * Validate obfuscation parameters; returns error message or null
   */
  static validateParams(p: AwgParams): string | null {
    return validateAwgParams(p);
  }

  /**
   * Calculate next available IP address for a client on the given server
   */
  static getNextClientIp(serverId: number, subnet = '10.8.0.1/24'): string {
    const rows = db.prepare('SELECT client_ip FROM clients WHERE server_id = ?').all(serverId) as { client_ip: string }[];
    return allocateIp(subnet, rows.map((r) => r.client_ip));
  }

  static getClientNetworkSettings(): ClientNetworkSettings {
    const mtu = Number(getSetting('client_mtu'));
    return {
      dns: getSetting('client_dns') || '1.1.1.1, 8.8.8.8',
      mtu: Number.isInteger(mtu) && mtu >= 576 && mtu <= 1500 ? mtu : 1280,
      allowedIps: awgAllowedIps(),
    };
  }

  /**
   * Generate client .conf file string
   */
  static generateClientConfig(
    server: Pick<ServerRow, 'host' | 'awg_port' | 'server_public_key'> & Partial<ServerRow>,
    client: Pick<ClientRow, 'client_ip' | 'client_private_key'> & { preshared_key?: string | null },
    settings = AwgService.getClientNetworkSettings()
  ): string {
    // Без ключа строка PresharedKey не пишется: «PresharedKey = null» клиенты WireGuard/AmneziaWG не принимают
    const psk = client.preshared_key || server.preshared_key;
    return `[Interface]
Address = ${client.client_ip}/32
DNS = ${settings.dns}
MTU = ${settings.mtu}
PrivateKey = ${client.client_private_key}
${renderAwgLines(paramsFromRow(server), 'client')}

[Peer]
PublicKey = ${server.server_public_key}
${psk ? `PresharedKey = ${psk}\n` : ''}AllowedIPs = ${settings.allowedIps.join(', ')}
Endpoint = ${formatEndpointHost(server.host)}:${server.awg_port}
PersistentKeepalive = 25
`;
  }

  /**
   * Generate full server config containing interface and all active peers.
   * Peer is active when the client is enabled and (if it belongs to a subscriber) the subscriber is active.
   */
  static generateServerConfig(
    server: Pick<ServerRow, 'server_private_key' | 'subnet' | 'awg_port'> & Partial<ServerRow>,
    clients: Array<Pick<ClientRow, 'enabled' | 'client_public_key' | 'client_ip'> & { preshared_key?: string | null; subscriber_active?: number }>
  ): string {
    let conf = `[Interface]
PrivateKey = ${server.server_private_key}
Address = ${server.subnet}
ListenPort = ${server.awg_port}
${renderAwgLines(paramsFromRow(server), 'server')}
`;

    for (const client of clients) {
      if (client.enabled && client.subscriber_active !== 0) {
        const psk = client.preshared_key || server.preshared_key;
        conf += `
[Peer]
PublicKey = ${client.client_public_key}
${psk ? `PresharedKey = ${psk}\n` : ''}AllowedIPs = ${client.client_ip}/32
`;
      }
    }

    return conf;
  }

  /**
   * Network address of the tunnel subnet (used for NAT inside the container)
   */
  static getTunnelNetwork(subnet: string): string {
    return parseSubnet(subnet, false).network;
  }
}
