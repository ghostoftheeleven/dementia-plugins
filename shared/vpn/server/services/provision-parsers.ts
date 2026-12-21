import { parseToolVersions } from '../../amneziawg/services/scan.js';
import { parseXrayVersion } from '../../vless-reality/services/statistics.js';
export { type DetectedContainer, type ScanResult, parseScanOutput } from '../../amneziawg/services/scan.js';
export { type XrayStatItem, parseXrayStats } from '../../vless-reality/services/statistics.js';

export interface OperationResult {
  success: boolean;
  error?: string;
}

export interface NodeInfo {
  awg_go: string | null;
  awg_tools: string | null;
  image: string | null;
  image_created: string | null;
}

/**
 * Разбор вывода команды версий (строки IMAGE / CREATED / GO / TOOLS). Вывод приходит с ноды и показывается в интерфейсе,
 * поэтому берутся только значения строго известного формата.
 */
export function parseNodeInfo(output: string): NodeInfo {
  const line = (key: string) => new RegExp(`^${key} (.*)$`, 'm').exec(output)?.[1]?.trim() ?? '';
  const { go, tools } = parseToolVersions(line);
  const image = /^[\w./:@-]{1,200}$/.test(line('IMAGE')) ? line('IMAGE') : null;
  const created = line('CREATED');
  return {
    awg_go: go,
    awg_tools: tools ?? parseXrayVersion(line),
    image,
    image_created: /^\d{4}-\d{2}-\d{2}T/.test(created) && !Number.isNaN(Date.parse(created)) ? new Date(created).toISOString() : null,
  };
}
