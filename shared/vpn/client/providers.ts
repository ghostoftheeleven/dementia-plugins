import { provider as amnezia } from '../amneziawg/provider';
import { provider as reality } from '../vless-reality/provider';
import { Handshake, Palette, RefreshCw, Server as ServerIcon, Users, Waypoints } from 'lucide-react';
import type { PluginMenuItem } from '../../plugins/menu';
import type { Server } from '../../types';

export const providers = [amnezia, reality] as const;
export const defaultProvider = amnezia;

export function extensionFor(id?: string) {
  return providers.find(provider => provider.id === id);
}

export function providerFor(protocol: Server['protocol']) {
  return providers.find(provider => provider.protocol === protocol) ?? defaultProvider;
}

export function configProvider(config: string) {
  return providers.find(provider => provider.matchesConfig(config)) ?? defaultProvider;
}

export function providerMenu(id: string): PluginMenuItem[] | undefined {
  const provider = extensionFor(id);
  if (!provider) return;
  return [
    { id: 'nodes', label: 'Ноды ' + provider.label, icon: ServerIcon, guestAllowed: true },
    { id: 'subscribers', label: 'Пользователи и подписки', icon: Users, guestAllowed: true },
    { id: 'subscription', label: 'Оформление подписки', icon: Palette, guestAllowed: false },
    { id: 'bridges', label: 'Мосты', icon: Waypoints, guestAllowed: true },
    { id: 'partners', label: 'Партнёры', icon: Handshake, guestAllowed: true },
    { id: 'updates', label: 'Обновления образов', icon: RefreshCw, guestAllowed: false },
  ];
}

export function sectionCount(id: string, pluginId: string, servers: Server[], subscribers: number, bridges: number) {
  if (id === 'subscribers') return subscribers || null;
  if (id === 'bridges') return bridges || null;
  if (id !== 'nodes') return null;
  return servers.filter(s => s.status !== 'uninstalled' && providerFor(s.protocol).id === pluginId).length || null;
}

export function bridgeProvider(installed: string[]) {
  return providers.find(p => installed.includes(p.id)) ?? defaultProvider;
}

export function protocolUpdate(server: Server) {
  return providerFor(server.protocol).availableUpdate(server);
}

export function protocolPort(destination: { awg_port: number }) {
  return destination.awg_port;
}
