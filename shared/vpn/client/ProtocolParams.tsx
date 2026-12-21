import type { Server } from '../../types';
import { AwgParamsModal } from '../amneziawg/AwgParamsModal';
import { VlessParamsModal } from '../vless-reality/VlessParamsModal';
import { providerFor } from './providers';

const modals = { awg: AwgParamsModal, vless: VlessParamsModal };

export function ProtocolParams({ server, ...props }: {
  server: Server | null; onClose: () => void; onUpdated: (server: Server) => void;
}) {
  if (!server) return null;
  const Modal = modals[providerFor(server.protocol).protocol];
  return <Modal key={server.id} isOpen server={server} {...props} />;
}
