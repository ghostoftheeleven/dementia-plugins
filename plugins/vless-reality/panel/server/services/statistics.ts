export interface XrayStatItem {
  email: string;
  uplink: number;
  downlink: number;
}

/**
 * Разбор вывода `xray api statsquery -s 127.0.0.1:10085 -reset`.
 * Вывод ноды — недоверенные данные: строгая фильтрация формата имён user>>><email_or_uuid>>>>traffic>>>uplink|downlink
 * и числовых значений байтов.
 */
export function parseXrayStats(output: string): XrayStatItem[] {
  const map = new Map<string, { uplink: number; downlink: number }>();
  if (!output || typeof output !== 'string') return [];

  const getOrCreate = (email: string) => {
    let entry = map.get(email);
    if (!entry) {
      entry = { uplink: 0, downlink: 0 };
      map.set(email, entry);
    }
    return entry;
  };

  const parseItem = (name: unknown, val: unknown) => {
    if (typeof name !== 'string') return;
    const match = /^user>>>([a-zA-Z0-9_-]{1,64})>>>traffic>>>(uplink|downlink)$/.exec(name.trim());
    if (!match) return;
    const email = match[1];
    const bytes = typeof val === 'number' ? val : parseInt(String(val), 10);
    if (!Number.isSafeInteger(bytes) || bytes <= 0) return;

    const entry = getOrCreate(email);
    if (match[2] === 'uplink') {
      entry.uplink += bytes;
    } else {
      entry.downlink += bytes;
    }
  };

  let parsedJson = false;
  try {
    const trimmed = output.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      const data = JSON.parse(trimmed);
      const items = Array.isArray(data?.stat) ? data.stat : Array.isArray(data) ? data : null;
      if (items) {
        for (const item of items) {
          parseItem(item?.name, item?.value);
        }
        parsedJson = true;
      }
    }
  } catch {
    // Не JSON — продолжаем разбор регулярным выражением
  }

  if (!parsedJson) {
    const re = /user>>>([a-zA-Z0-9_-]{1,64})>>>traffic>>>(uplink|downlink)[\s":=]+(\d+)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(output)) !== null) {
      const email = m[1];
      const dir = m[2];
      const bytes = parseInt(m[3], 10);
      if (Number.isSafeInteger(bytes) && bytes > 0) {
        const entry = getOrCreate(email);
        if (dir === 'uplink') entry.uplink += bytes;
        else entry.downlink += bytes;
      }
    }
  }

  return Array.from(map.entries()).map(([email, traffic]) => ({
    email,
    uplink: traffic.uplink,
    downlink: traffic.downlink,
  }));
}

export function parseXrayVersion(line: (key:string) => string) {
  const xray = /Xray\s+v?(\d[\w.+-]{0,40})/i.exec(line('XRAY'));
  return xray ? `Xray ${xray[1]}` : null;
}
