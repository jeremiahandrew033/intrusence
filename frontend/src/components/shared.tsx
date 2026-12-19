/**
 * Shared badge/utility components for Intrusence frontend.
 * Updated to high-contrast SOC Red/Dark theme.
 */

// ── Severity Badge ──────────────────────────────────────────────────────────
export function SeverityBadge({ severity }: { severity: string }) {
  const cls: Record<string, string> = {
    CRITICAL: 'badge badge-critical',
    HIGH:     'badge badge-high',
    MEDIUM:   'badge badge-medium',
    LOW:      'badge badge-low',
  };
  const dots: Record<string, string> = {
    CRITICAL: 'bg-[#FF3131]',
    HIGH:     'bg-[#FF6B00]',
    MEDIUM:   'bg-[#FFB000]',
    LOW:      'bg-[#888888]',
  };
  const upper = (severity || 'LOW').toUpperCase();
  return (
    <span className={cls[upper] || 'badge badge-low'}>
      <span className={`w-1.5 h-1.5 rounded-full inline-block ${dots[upper] || 'bg-[#888888]'}`} />
      {upper}
    </span>
  );
}

// ── Data Source Badge ───────────────────────────────────────────────────────
export function DataSourceBadge({ source }: { source: string }) {
  const lower = (source || '').toLowerCase();
  const map: Record<string, { cls: string; label: string }> = {
    live:    { cls: 'badge badge-live',    label: '⬤ LIVE'    },
    demo:    { cls: 'badge badge-demo',    label: '◈ DEMO'    },
    dataset: { cls: 'badge badge-dataset', label: '⊞ DATASET' },
  };
  const cfg = map[lower] || { cls: 'badge', label: 'Unknown' };
  return <span className={cfg.cls}>{cfg.label}</span>;
}

// ── Alert Status Badge ──────────────────────────────────────────────────────
export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, string> = {
    NEW:            'badge badge-new',
    INVESTIGATING:  'badge badge-investigating',
    RESOLVED:       'badge badge-resolved',
    FALSE_POSITIVE: 'badge badge-false-positive',
  };
  const upper = (status || 'NEW').toUpperCase();
  return <span className={map[upper] || 'badge badge-new'}>{upper.replace('_', ' ')}</span>;
}

// ── Risk Score Cell ─────────────────────────────────────────────────────────
export function RiskScore({ score }: { score: number }) {
  const color =
    score >= 80 ? '#FF3131'
    : score >= 60 ? '#FF6B00'
    : score >= 30 ? '#FFB000'
    : '#888888';
  return (
    <span className="font-mono tabular-nums font-bold" style={{ color }}>
      {score}
    </span>
  );
}

// ── Severity → label ────────────────────────────────────────────────────────
export function riskLabel(score: number): string {
  if (score >= 80) return 'CRITICAL';
  if (score >= 60) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

// ── Threat color palette (matches CIC-IDS2017 classes) ─────────────────────
export const THREAT_COLORS: Record<string, string> = {
  'DDoS':                       '#FF3131',
  'DoS Hulk':                   '#E50914',
  'DoS GoldenEye':              '#FF6B00',
  'DoS Slowloris':              '#FF8533',
  'DoS SlowHTTPTest':           '#FFB000',
  'FTP-Patator':                '#E50914',
  'SSH-Patator':                '#FF3131',
  'PortScan':                   '#FF6B00',
  'Bot':                        '#FF3131',
  'Infiltration':               '#E50914',
  'Web Attack-Brute Force':     '#FF6B00',
  'Web Attack-XSS':             '#FFB000',
  'Web Attack-SQL Injection':   '#FF3131',
  'BENIGN':                     '#888888',
};

export function getThreatColor(name: string): string {
  return THREAT_COLORS[name] || '#888888';
}

// ── Chart tooltip style ─────────────────────────────────────────────────────
export const CHART_TOOLTIP_STYLE = {
  contentStyle: {
    backgroundColor: '#111111',
    border: '1px solid #262626',
    borderRadius: '10px',
    fontSize: '12px',
    color: '#F5F5F5',
  },
  labelStyle: { color: '#888888', marginBottom: 4 },
  cursor: { stroke: 'rgba(229, 9, 20, 0.3)', strokeWidth: 1 },
};

// ── Spinner ─────────────────────────────────────────────────────────────────
export function Spinner({ size = 20 }: { size?: number }) {
  return (
    <svg className="spinner text-[#E50914]" width={size} height={size} viewBox="0 0 24 24" fill="none">
      <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" strokeOpacity="0.2" />
      <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

// ── Page Header ─────────────────────────────────────────────────────────────
export function PageHeader({
  title, subtitle, children
}: {
  title: string; subtitle?: string; children?: React.ReactNode
}) {
  return (
    <div className="flex items-end justify-between mb-8">
      <div>
        <h2 className="text-2xl font-bold text-[#F5F5F5] mb-1">{title}</h2>
        {subtitle && <p className="text-sm text-[#888888]">{subtitle}</p>}
      </div>
      {children && <div className="flex items-center gap-3">{children}</div>}
    </div>
  );
}

// ── Empty State ─────────────────────────────────────────────────────────────
export function EmptyState({ message = 'No data available.' }: { message?: string }) {
  return (
    <tr>
      <td colSpan={99} className="px-4 py-12 text-center text-[#888888] text-sm">{message}</td>
    </tr>
  );
}
