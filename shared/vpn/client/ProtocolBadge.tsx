import { providerFor } from './providers';
import type { NodeProtocol } from '../../types';

export function ProtocolBadge({ protocol }: { protocol: NodeProtocol }) {
  const provider = providerFor(protocol);
  return (
    <span className={`rounded-full px-2 py-0.5 font-mono text-xs font-semibold ${provider.badgeStyle}`}>
      {provider.badge}
    </span>
  );
}
