import { useState, useEffect, useCallback } from 'react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, ResponsiveContainer,
  BarChart, Bar, Cell, Tooltip
} from 'recharts';
import {
  Shield, AlertTriangle, Activity, Zap, TrendingUp, RefreshCw,
  Database, Radio, Cpu
} from 'lucide-react';
import client from '../api/client';
import {
  SeverityBadge, DataSourceBadge, RiskScore,
  getThreatColor, CHART_TOOLTIP_STYLE, Spinner, PageHeader
} from '../components/shared';

// ── Types ────────────────────────────────────────────────────────────────────
interface DashboardStats {
  totalTraffic: number;
  anomaliesDetected: number;
  currentRiskScore: number;
  activeThreats: number;
  recentFeed?: ThreatEvent[];
  riskComponents?: Record<string, number>;
  sourceCounts?: Record<string, number>;
}

interface ThreatEvent {
  id: number;
  timestamp: string;
  source_ip: string;
  attack_type: string;
  severity: string;
  data_source: string;
  risk_score: number;
}

// ── Risk Gauge SVG ───────────────────────────────────────────────────────────
function RiskGauge({ score }: { score: number }) {
  const RADIUS = 70;
  const CIRC = 2 * Math.PI * RADIUS;
  // Semi-circle: use 75% of circumference
  const ARC = CIRC * 0.75;
  const offset = ARC - (score / 100) * ARC;

  const color =
    score >= 80 ? '#FF3131'
    : score >= 60 ? '#FF6B00'
    : score >= 30 ? '#FFB000'
    : '#888888';

  const label =
    score >= 80 ? 'CRITICAL'
    : score >= 60 ? 'HIGH'
    : score >= 30 ? 'MEDIUM'
    : 'LOW';

  return (
    <div className="flex flex-col items-center">
      <div className="relative">
        <svg width="180" height="130" viewBox="0 0 180 130">
          <defs>
            <linearGradient id="gaugeGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#888888" />
              <stop offset="30%" stopColor="#FFB000" />
              <stop offset="65%" stopColor="#FF6B00" />
              <stop offset="100%" stopColor="#FF3131" />
            </linearGradient>
          </defs>
          {/* Track */}
          <circle cx="90" cy="90" r={RADIUS}
            fill="none" stroke="#262626" strokeWidth="12"
            strokeDasharray={`${ARC} ${CIRC - ARC}`}
            strokeDashoffset={CIRC * 0.125}
            transform="rotate(-225 90 90)" strokeLinecap="round" />
          {/* Fill */}
          <circle cx="90" cy="90" r={RADIUS}
            fill="none" stroke={color} strokeWidth="12"
            strokeDasharray={`${ARC - offset} ${CIRC - (ARC - offset)}`}
            strokeDashoffset={CIRC * 0.125}
            transform="rotate(-225 90 90)" strokeLinecap="round"
            style={{ transition: 'stroke-dasharray 1.5s cubic-bezier(0.23,1,0.32,1), stroke 0.5s ease', filter: `drop-shadow(0 0 8px ${color}60)` }}
          />
          {/* Score text */}
          <text x="90" y="85" textAnchor="middle" fill="#F5F5F5" fontSize="28" fontWeight="800" fontFamily="'JetBrains Mono', monospace">
            {Math.round(score)}
          </text>
          <text x="90" y="100" textAnchor="middle" fill="#888888" fontSize="9" fontWeight="600" letterSpacing="2">
            / 100
          </text>
        </svg>
        <div className="absolute bottom-2 left-0 right-0 text-center">
          <span className="text-xs font-bold tracking-widest" style={{ color }}>{label}</span>
        </div>
      </div>
      <p className="text-[10px] text-[#888888] mt-1 uppercase tracking-widest font-medium">Project Risk Score</p>
    </div>
  );
}

// ── Risk Components Bar ──────────────────────────────────────────────────────
function RiskComponentBar({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div className="mb-3">
      <div className="flex justify-between mb-1">
        <span className="text-xs text-[#888888]">{label}</span>
        <span className="text-xs font-mono font-semibold" style={{ color }}>{Math.round(value)}</span>
      </div>
      <div className="h-1.5 rounded-full bg-[#181818] border border-[#262626]">
        <div className="h-full rounded-full transition-all duration-1000"
          style={{ width: `${Math.min(value, 100)}%`, background: color, boxShadow: `0 0 6px ${color}60` }} />
      </div>
    </div>
  );
}

// ── Stat Card ────────────────────────────────────────────────────────────────
function StatCard({
  title, value, icon, sub, alertLevel = 'none'
}: {
  title: string; value: string | number | undefined;
  icon: React.ReactNode; sub?: string;
  alertLevel?: 'none' | 'high' | 'critical';
}) {
  return (
    <div className={`stat-card ${alertLevel === 'critical' ? 'alert-critical' : alertLevel === 'high' ? 'alert-high' : ''}`}>
      <div className="flex items-start justify-between mb-4">
        <div className="p-2.5 rounded-xl bg-[#181818] border border-[#262626]">
          {icon}
        </div>
        {alertLevel !== 'none' && (
          <span className={`w-2 h-2 rounded-full animate-pulse mt-1 ${alertLevel === 'critical' ? 'bg-[#FF3131]' : 'bg-[#FF6B00]'}`} />
        )}
      </div>
      <div>
        <p className="text-xs font-medium text-[#888888] uppercase tracking-wider mb-1">{title}</p>
        <div className="text-2xl font-bold text-[#F5F5F5] font-mono tabular-nums mb-1">{value ?? '—'}</div>
        {sub && <div className="text-xs text-[#888888]">{sub}</div>}
      </div>
    </div>
  );
}

// ── Main Dashboard ────────────────────────────────────────────────────────────
export default function Dashboard() {
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [trend, setTrend] = useState<any[]>([]);
  const [threats, setThreats] = useState<any[]>([]);
  const [failed, setFailed] = useState(false);
  const isDemo = (stats?.sourceCounts?.demo ?? 0) > 0;
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null);

  const RISK_COMPONENTS = [
    { key: 'attack_severity', label: 'Severity', color: '#FF3131' },
    { key: 'model_confidence', label: 'Classification score', color: '#E50914' },
    { key: 'anomaly_score', label: 'Anomaly Score', color: '#FF6B00' },
    { key: 'attack_frequency', label: 'Frequency', color: '#FFB000' },
    { key: 'asset_criticality', label: 'Criticality', color: '#888888' },
  ].filter(c => typeof stats?.riskComponents?.[c.key] === 'number')
   .map(c => ({ ...c, value: stats!.riskComponents![c.key] }));

  const fetchData = useCallback(async () => {
    try {
      const [s, t, th] = await Promise.all([
        client.get('/dashboard/stats'),
        client.get('/dashboard/trend'),
        client.get('/dashboard/threats'),
      ]);
      setStats(s.data);
      setTrend(t.data);
      setThreats(th.data);
      setFailed(false);
      setLastRefresh(new Date());
    } catch {
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, [fetchData]);

  if (loading) {
    return (
      <div className="flex h-full items-center justify-center min-h-[60vh]">
        <div className="flex flex-col items-center gap-4">
          <Spinner size={32} />
          <p className="text-sm text-[#888888]">Connecting to AI Engine...</p>
        </div>
      </div>
    );
  }

  if (!stats || failed) return <div className="p-8" role="alert"><h2 className="text-xl font-semibold">Dashboard unavailable</h2><p>Unable to retrieve current data. No risk assessment is available. {lastRefresh && `Last successful update: ${lastRefresh.toLocaleString()}`}</p><button className="btn btn-ghost" onClick={fetchData}>Retry</button></div>;
  const score = stats.currentRiskScore;

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      {/* Header */}
      <PageHeader title="Real-Time Intelligence" subtitle="AI-powered network monitoring · CIC-IDS2017 Dataset">
        <div className="flex items-center gap-2">
          <span className={`pulse-dot ${isDemo ? 'bg-[#FFB000]' : 'bg-[#FF3131]'}`}
            style={{ color: isDemo ? '#FFB000' : '#FF3131' }} />
          <span className="text-xs text-[#888888]">
            {isDemo ? 'Contains demo data' : 'Stored events'}
          </span>
        </div>
        <span className="text-xs text-[#888888]">
          Updated {lastRefresh?.toLocaleTimeString() ?? '—'}
        </span>
        <button onClick={fetchData} className="btn btn-ghost btn-sm" title="Refresh">
          <RefreshCw size={13} />
        </button>
      </PageHeader>

      {/* ── Row 1: Stats + Gauge ────────────────────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-5 mb-6">
        {/* 4 stat cards */}
        <div className="lg:col-span-4 grid grid-cols-2 xl:grid-cols-4 gap-5">
          <StatCard
            title="Recorded flows"
            value={stats?.totalTraffic.toLocaleString()}
            icon={<Activity size={18} className="text-[#F5F5F5]" />}
            sub="Stored traffic events"
          />
          <StatCard
            title="Malicious predictions"
            value={stats?.anomaliesDetected.toLocaleString()}
            icon={<AlertTriangle size={18} className="text-[#FFB000]" />}
            sub="Recorded classifier results"
          />
          <StatCard
            title="Active Threats"
            value={stats?.activeThreats.toLocaleString()}
            icon={<Zap size={18} className="text-[#FF3131]" />}
            sub="Nearest Centroid Stage 2"
            alertLevel={stats && stats.activeThreats > 10 ? 'high' : 'none'}
          />
          <StatCard
            title="Threat Types"
            value={threats.length}
            icon={<Database size={18} className="text-[#FF6B00]" />}
            sub="CIC-IDS2017 classes"
          />
        </div>

        {/* Risk Gauge */}
        <div className="stat-card flex flex-col items-center justify-center"
          style={{ borderColor: score >= 80 ? 'rgba(255,49,49,0.5)' : score >= 60 ? 'rgba(255,107,0,0.4)' : '#262626' }}>
          <RiskGauge score={score} />
        </div>
      </div>

      {/* ── Row 2: Area Chart + Risk Components ────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 mb-6">
        <div className="lg:col-span-2 glass-panel p-6 scanline-container">
          <div className="flex justify-between items-center mb-5">
            <div>
              <h3 className="text-base font-semibold text-[#F5F5F5]">Risk Score Timeline</h3>
              <p className="text-xs text-[#888888] mt-0.5">Stored Project Risk Score (0–100)</p>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#FF3131] animate-pulse" />
              <span className="text-xs text-[#888888]">Recorded</span>
            </div>
          </div>
          <div className="h-[240px]">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend} margin={{ top: 5, right: 5, left: -25, bottom: 0 }}>
                <defs>
                  <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#E50914" stopOpacity={0.4} />
                    <stop offset="100%" stopColor="#E50914" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#262626" vertical={false} />
                <XAxis dataKey="time" stroke="#888888" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis stroke="#888888" fontSize={11} tickLine={false} axisLine={false} domain={[0, 100]} />
                <Tooltip {...CHART_TOOLTIP_STYLE} />
                <Area type="monotone" dataKey="score" stroke="#E50914" strokeWidth={2.5}
                  fill="url(#scoreGrad)" dot={false} activeDot={{ r: 5, fill: '#FF3131', strokeWidth: 0 }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Risk Score Components */}
        <div className="glass-panel p-6">
          <div className="flex items-center gap-2 mb-5">
            <TrendingUp size={16} className="text-[#FF3131]" />
            <div>
              <h3 className="text-base font-semibold text-[#F5F5F5]">Risk Components</h3>
              <p className="text-xs text-[#888888] mt-0.5">5-factor weighted score</p>
            </div>
          </div>
          <div className="mt-3">
            {!RISK_COMPONENTS.length && <p className="text-xs text-[#888888]">No recorded component data.</p>}
            {RISK_COMPONENTS.map((c) => (
              <RiskComponentBar key={c.label} label={c.label} value={c.value} color={c.color} />
            ))}
          </div>
          <div className="mt-4 p-3 rounded-xl bg-[#181818] border border-[#262626]">
            <p className="text-[10px] text-[#888888] leading-relaxed">
              <strong className="text-[#F5F5F5]">Project Risk Score</strong> — custom 5-component weighted metric (not an industry standard). Components: severity (30%), classification score (25%), anomaly (20%), frequency (15%), criticality (10%).
            </p>
          </div>
        </div>
      </div>

      {/* ── Row 3: Threat Distribution + Feed ──────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 mb-6">
        {/* Bar chart */}
        <div className="glass-panel p-6">
          <div className="flex items-center gap-2 mb-5">
            <Cpu size={16} className="text-[#FF6B00]" />
            <div>
              <h3 className="text-base font-semibold text-[#F5F5F5]">Threat Classification</h3>
              <p className="text-xs text-[#888888] mt-0.5">Nearest Centroid · Stage 2</p>
            </div>
          </div>
          <div className="h-[260px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={threats.slice(0, 7)} layout="vertical" margin={{ top: 0, right: 20, left: 5, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#262626" horizontal={false} />
                <XAxis type="number" stroke="#888888" fontSize={10} tickLine={false} axisLine={false} />
                <YAxis dataKey="name" type="category" stroke="#888888" fontSize={10} tickLine={false} axisLine={false} width={110} />
                <Tooltip {...CHART_TOOLTIP_STYLE} cursor={{ fill: '#181818' }} />
                <Bar dataKey="value" radius={[0, 4, 4, 0]}>
                  {threats.slice(0, 7).map((entry) => (
                    <Cell key={entry.name} fill={getThreatColor(entry.name)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Recent Feed */}
        <div className="lg:col-span-2 glass-panel p-6">
          <div className="flex items-center justify-between mb-5">
            <div className="flex items-center gap-2">
              <Radio size={16} className="text-[#FF3131]" />
              <div>
                <h3 className="text-base font-semibold text-[#F5F5F5]">Recent Threat Feed</h3>
                <p className="text-xs text-[#888888] mt-0.5">Most recent malicious events</p>
              </div>
            </div>
            {isDemo && <span className="badge badge-demo">◈ DEMO</span>}
          </div>

          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source IP</th>
                  <th>Attack Type</th>
                  <th>Severity</th>
                  <th>Source</th>
                  <th className="text-right">Risk</th>
                </tr>
              </thead>
              <tbody>
                {(stats?.recentFeed ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-center py-8 text-[#888888]">No recent threats detected.</td>
                  </tr>
                ) : (
                  (stats?.recentFeed ?? []).map((e) => (
                    <tr key={e.id}>
                      <td className="font-mono text-xs text-[#888888]">{e.timestamp}</td>
                      <td className="font-mono text-xs text-[#F5F5F5]">{e.source_ip}</td>
                      <td className="text-xs">
                        <span className="text-[#F5F5F5] font-medium">{e.attack_type}</span>
                      </td>
                      <td><SeverityBadge severity={e.severity} /></td>
                      <td><DataSourceBadge source={e.data_source} /></td>
                      <td className="text-right"><RiskScore score={e.risk_score} /></td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
