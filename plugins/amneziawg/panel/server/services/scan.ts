export interface DetectedContainer {
  name: string;
  id: string | null;
  image: string;
  running: boolean;
  confPath: string | null;
  tool: 'awg' | 'wg';
  managedBy: 'demension' | 'amnezia';
  config: string | null;
  clientNames: Record<string, string>;
}

export interface ScanResult {
  /** Найден работающий контейнер с конфигурацией, который можно подключить без установки */
  found: boolean;
  containers: { name: string; image: string; running: boolean; managedBy: string }[];
  message: string;
  adopted?: {
    container: string;
    managedBy: string;
    awgVersion: number;
    port: number;
    subnet: string;
    importedPeers: number;
    skippedPeers: number;
  };
}

/**
 * Разбор вывода скрипта сканирования (маркеры ---CONTAINER / ---CONF / ---TOOL / ---CLIENTS / ---DEMENTIA)
 */
export function parseScanOutput(output: string): DetectedContainer[] {
  const containers: DetectedContainer[] = [];
  let current: DetectedContainer | null = null;
  let mode: 'conf' | 'clients' | null = null;
  let buffer: string[] = [];

  for (const line of output.split(/\r?\n/)) {
    if (mode) {
      if ((mode === 'conf' && line === '---ENDCONF') || (mode === 'clients' && line === '---ENDCLIENTS')) {
        if (current && mode === 'conf') current.config = buffer.join('\n');
        if (current && mode === 'clients') {
          try {
            const table = JSON.parse(buffer.join('\n'));
            for (const entry of Array.isArray(table) ? table : []) {
              const name = entry?.userData?.clientName;
              if (entry?.clientId && typeof name === 'string' && name.trim()) current.clientNames[entry.clientId] = name.trim();
            }
          } catch {
            // clientsTable не JSON — имена не импортируются
          }
        }
        mode = null;
        buffer = [];
      } else {
        buffer.push(line);
      }
      continue;
    }

    if (line.startsWith('---CONTAINER ')) {
      const [name, image, running, id] = line.slice('---CONTAINER '.length).split('|');
      current = {
        name,
        id: /^[a-f0-9]{64}$/.test(id ?? '') ? id : null,
        image: image || '',
        running: running === 'true',
        confPath: null,
        tool: 'awg',
        managedBy: 'amnezia',
        config: null,
        clientNames: {},
      };
      containers.push(current);
    } else if (current && line.startsWith('---CONF ')) {
      current.confPath = line.slice('---CONF '.length).trim();
      mode = 'conf';
    } else if (current && line.startsWith('---TOOL ')) {
      current.tool = line.includes('awg') ? 'awg' : 'wg';
    } else if (current && line === '---CLIENTS') {
      mode = 'clients';
    } else if (current && line === '---DEMENTIA') {
      current.managedBy = 'demension';
    }
  }
  return containers;
}


export function parseToolVersions(line: (key:string) => string) {
  const go = /amneziawg-go\s+v?(\d[\w.+-]{0,40})/.exec(line('GO'))?.[1] ?? null;
  const tools = /(amneziawg-tools|wireguard-tools)\s+v?(\d[\w.+-]{0,40})/.exec(line('TOOLS'));
  return { go, tools: tools ? `${tools[1]} ${tools[2]}` : null };
}
