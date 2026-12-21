export type NodeProtocol = 'awg' | 'vless';
export const NODE_PROTOCOLS: readonly NodeProtocol[] = ['awg', 'vless'];

export function nodeProtocol(row: { protocol?: string | null } | null | undefined): NodeProtocol {
  return row?.protocol === 'vless' ? 'vless' : 'awg';
}
