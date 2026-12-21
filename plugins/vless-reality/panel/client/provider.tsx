import { Zap } from 'lucide-react';
import type { Server } from '../../types';

export const provider = {
  id: 'vless-reality',
  protocol: 'vless',
  name: 'VLESS Reality',
  label: 'VLESS',
  badge: 'VLESS',
  badgeStyle: 'bg-info-soft text-info',
  icon: Zap,
  extension: 'txt',
  matchesConfig: (config: string) => config.startsWith('vless://'),
  configTitle: 'Ссылка VLESS',
  downloadLabel: 'Скачать ссылку (.txt)',
  qrGuide: 'Отсканируйте QR-код в приложении с поддержкой VLESS Reality.',
  availableUpdate: () => null,
  describe: (s: Server, peers: string) => [s.host + ':' + s.awg_port + '/tcp', 'Пиры онлайн: ' + peers, 'VLESS Reality'],
} as const;
