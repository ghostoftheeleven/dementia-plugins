import { Shield } from 'lucide-react';
import type { Server } from '../../types';

export const provider = {
  id: 'amneziawg',
  protocol: 'awg',
  name: 'AmneziaWG',
  label: 'AmneziaWG',
  badge: 'AWG',
  badgeStyle: 'bg-soft text-muted',
  icon: Shield,
  extension: 'conf',
  matchesConfig: (config: string) => config.includes('[Interface]'),
  configTitle: 'Содержимое .conf',
  downloadLabel: 'Скачать .conf файл',
  qrGuide: <>Отсканируйте камерой смартфона в приложении <span className="text-ok font-medium">AmneziaWG</span> (для Amnezia VPN импортируйте .conf файл)</>,
  availableUpdate: (s: Server) => s.remote_panel_id === null && s.status !== 'uninstalled' && s.awg_version < s.latest_awg_version
    ? { version: s.latest_awg_version + '.x', label: 'AmneziaWG ' + s.latest_awg_version + '.x' } : null,
  describe: (s: Server, peers: string) => [s.host + ':' + s.awg_port + '/udp', 'Пиры онлайн: ' + peers, 'AmneziaWG ' + s.awg_version + '.x'],
} as const;
