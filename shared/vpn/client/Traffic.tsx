import { useState } from 'react';
import { MetricCurve } from '../../components/ui/MetricCurve';
import type { Overview } from '../../types';
import { formatBytes, parseServerDate } from '../../utils';

const date = (value: string | null) => value ? parseServerDate(value).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' }) : 'Нет данных';
const muted = 'text-xs text-muted leading-relaxed';

function trafficSeries(data: Overview, days: number) {
  const step = days === 1 ? 1 : 24;
  const last = Math.floor(data.hour / step);
  const first = last - (days === 1 ? 24 : days) + 1;
  const bins = Array.from({ length: last - first + 1 }, (_, i) => {
    const hour = (first + i) * step;
    return { hour, rx: 0, tx: 0, tracked: (hour + step) * 3600 > data.since };
  });
  for (const p of data.traffic) {
    const bin = bins[Math.floor(p.hour / step) - first];
    if (bin) { bin.rx += p.rx; bin.tx += p.tx; }
  }
  return bins;
}

export function Traffic({ data }: { data: Overview }) {
  const [days, setDays] = useState(1);
  const [focus, setFocus] = useState<number>();
  const bins = trafficSeries(data, days);
  const peak = Math.max(1, ...bins.map(b => Math.max(b.rx, b.tx)));
  const series = (field: 'rx' | 'tx') => bins.map((b, i) => b.tracked ? {
    x: (i + .5) * 720 / bins.length, y: 180 - b[field] * 176 / peak,
  } : null);
  const selected = bins.find(b => b.hour === focus);
  const sample = selected ?? bins.reduce((s, b) => ({ rx: s.rx + b.rx, tx: s.tx + b.tx }), { rx: 0, tx: 0 });
  const label = (hour: number) => new Date(hour * 3600000).toLocaleString('ru-RU',
    days === 1 ? { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' } : { day: '2-digit', month: 'short', timeZone: 'UTC' });
  return <div>
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-baseline flex-wrap gap-3"><strong className="font-mono text-2xl tracking-tight">
        {selected && !selected.tracked ? 'Нет замеров' : formatBytes(sample.rx + sample.tx)}</strong>
        <span className={muted}>{selected ? `${label(selected.hour)} UTC` : 'За период'}</span>
      </div>
      <div className="flex gap-1 bg-paper p-1 rounded-lg border border-line">
        {[1, 7, 30].map(d => <button key={d} aria-pressed={d === days}
          className="min-h-10 px-3 rounded-md text-xs text-muted aria-pressed:text-brand aria-pressed:bg-brand-soft"
          onClick={() => { setDays(d); setFocus(undefined); }}>{d === 1 ? '24 ч' : `${d} дн.`}</button>)}
      </div>
    </div>
    <div className={`flex flex-wrap gap-4 text-xs font-mono mt-2 ${selected && !selected.tracked ? 'invisible' : ''}`}>
      <span className="text-brand">↓ Получено {formatBytes(sample.tx)}</span>
      <span className="text-violet">↑ Отдано {formatBytes(sample.rx)}</span>
    </div>
    <div className="relative h-44 mt-5 flex" onMouseLeave={() => setFocus(undefined)}>
      <svg viewBox="0 0 720 184" className="absolute inset-0 w-full h-full pointer-events-none" preserveAspectRatio="none" aria-hidden="true">
        {[4, 48, 92, 136, 180].map(y => <path key={y} d={`M0 ${y}h720`} stroke="var(--color-line)" strokeDasharray="4 5" />)}
        <MetricCurve points={series('tx')} color="var(--color-brand)" baseline={180} />
        <MetricCurve points={series('rx')} color="var(--color-violet)" baseline={180} />
      </svg>
      {bins.map(b => <button key={b.hour} className="relative flex-1 min-w-0 hover:bg-brand-soft focus-visible:outline-brand"
        onMouseEnter={() => setFocus(b.hour)} onFocus={() => setFocus(b.hour)} onBlur={() => setFocus(undefined)}
        onClick={e => { e.currentTarget.focus(); setFocus(b.hour); }}
        aria-label={`${label(b.hour)} UTC: ${b.tracked ? formatBytes(b.rx + b.tx) : 'нет замеров'}`}>
        {focus === b.hour && <span className="absolute inset-y-0 left-1/2 w-px bg-muted" />}
      </button>)}
    </div>
    <div className="flex justify-between text-xs text-muted font-mono mt-2">
      <span>{label(bins[0].hour)}</span><span>{label(bins[Math.floor(bins.length / 2)].hour)} UTC</span><span>{label(bins[bins.length - 1].hour)}</span>
    </div>
    <p className={`${muted} mt-3`}>Учёт с {date(new Date(data.since * 1000).toISOString())}. При отсутствии трафика или свежего опроса прироста не будет.</p>
  </div>;
}
