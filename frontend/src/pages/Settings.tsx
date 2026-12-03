import { useState, useEffect } from 'react';
import { Settings, Shield, Database, Cpu, Server, CheckCircle, XCircle, Info } from 'lucide-react';
import client from '../api/client';
import { PageHeader, Spinner } from '../components/shared';
import { useAuth } from '../context/AuthContext';

interface HealthData {
  status: string;
  service: string;
  version: string;
}

const ALL_DATASET_CLASSES = [
  'BENIGN', 'DDoS', 'DoS Hulk', 'DoS GoldenEye', 'DoS Slowloris',
  'DoS SlowHTTPTest', 'FTP-Patator', 'SSH-Patator', 'PortScan',
  'Bot', 'Infiltration', 'Web Attack-Brute Force',
  'Web Attack-XSS', 'Web Attack-SQL Injection',
];

const SEVERITY_BANDS = [
  { range: '0 – 29', label: 'LOW', color: '#888888', desc: 'Negligible threat, monitor only' },
  { range: '30 – 59', label: 'MEDIUM', color: '#FFB000', desc: 'Investigate within 24h' },
  { range: '60 – 79', label: 'HIGH', color: '#FF6B00', desc: 'Respond within 1 hour' },
  { range: '80 – 100', label: 'CRITICAL', color: '#FF3131', desc: 'Immediate response required' },
];

const RISK_WEIGHTS = [
  { component: 'Severity', weight: '30%', description: 'Mapped attack severity (1–10 scale)' },
  { component: 'Confidence', weight: '25%', description: 'Model classification confidence' },
  { component: 'Anomaly Score', weight: '20%', description: 'Isolation Forest output (0–1)' },
  { component: 'Frequency', weight: '15%', description: 'Attack occurrence count' },
  { component: 'Asset Criticality', weight: '10%', description: 'Target asset criticality level' },
];

export default function SettingsPage() {
  const { user } = useAuth();
  const [health, setHealth] = useState<HealthData | null>(null);
  const [checking, setChecking] = useState(false);
  const [ready, setReady] = useState<{database_ready: boolean; models_ready: boolean} | null>(null);

  const checkHealth = async () => {
    setChecking(true);
    try {
      const res = await client.get('/health');
      setHealth(res.data);
      const readiness = await client.get('/ready', { validateStatus: s => s === 200 || s === 503 });
      setReady(readiness.data);
    } catch {
      setHealth(null); setReady(null);
    } finally {
      setChecking(false);
    }
  };

  useEffect(() => { checkHealth(); const timer = setInterval(checkHealth, 15000); return () => clearInterval(timer); }, []);

  return (
    <div className="p-8 pb-20 max-w-4xl mx-auto fade-in">
      <PageHeader title="Settings" subtitle="System configuration · model info · dataset reference" />

      {/* System Status */}
      <section className="glass-panel p-6 mb-5">
        <div className="flex items-center justify-between mb-5">
          <div className="flex items-center gap-2">
            <Server size={16} className="text-[#E50914]" />
            <h3 className="text-base font-semibold text-[#F5F5F5]">System Health</h3>
          </div>
          <button onClick={checkHealth} disabled={checking} className="btn btn-ghost btn-sm">
            {checking ? <Spinner size={13} /> : 'Check'}
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            {
              label: 'Backend API',
              value: health ? 'Online' : 'Offline',
              icon: health ? <CheckCircle size={16} className="text-[#FF3131]" /> : <XCircle size={16} className="text-[#E50914]" />,
              sub: health ? `v${health.version}` : 'Not reachable',
            },
            { label: 'Database', value: ready ? (ready.database_ready ? 'Ready' : 'Unavailable') : 'Unknown', icon: <Database size={16} className="text-[#FF6B00]" />, sub: 'ainids.db' },
            { label: 'Stage 1 Model', value: ready ? (ready.models_ready ? 'Ready' : 'Unavailable') : 'Unknown', icon: <Cpu size={16} className="text-[#E50914]" />, sub: 'Isolation Forest' },
            { label: 'Stage 2 Model', value: ready ? (ready.models_ready ? 'Ready' : 'Unavailable') : 'Unknown', icon: <Cpu size={16} className="text-[#FF3131]" />, sub: 'Nearest Centroid' },
          ].map(({ label, value, icon, sub }) => (
            <div key={label} className="rounded-xl p-4 bg-[#181818] border border-[#262626]">
              <div className="flex items-center gap-2 mb-2">{icon}<span className="text-xs text-[#888888]">{label}</span></div>
              <div className="text-sm font-semibold text-[#F5F5F5]">{value}</div>
              <div className="text-xs text-[#888888] mt-0.5">{sub}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Current User */}
      <section className="glass-panel p-6 mb-5">
        <div className="flex items-center gap-2 mb-5">
          <Shield size={16} className="text-[#FF3131]" />
          <h3 className="text-base font-semibold text-[#F5F5F5]">Session Info</h3>
        </div>
        <div className="grid grid-cols-3 gap-4">
          {[
            { label: 'Username', value: user?.username || '—' },
            { label: 'Role', value: user?.role || '—' },
            { label: 'Auth Method', value: 'HttpOnly browser session' },
          ].map(({ label, value }) => (
            <div key={label}>
              <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">{label}</p>
              <p className="text-sm font-mono text-[#F5F5F5]">{value}</p>
            </div>
          ))}
        </div>
        <div className="mt-4 p-3 rounded-lg text-xs text-[#888888] bg-[#181818] border border-[#262626]">
          <Info size={12} className="inline mr-1.5 text-[#E50914]" />
          Token expires per the server's ACCESS_TOKEN_EXPIRE_MINUTES setting. Login attempts are rate-limited per client and account.
        </div>
      </section>

      {/* Risk Score Formula */}
      <section className="glass-panel p-6 mb-5">
        <div className="flex items-center gap-2 mb-5">
          <Settings size={16} className="text-[#FFB000]" />
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">Project Risk Score Formula</h3>
            <p className="text-xs text-[#888888] mt-0.5">Custom 5-component weighted metric (not an industry standard)</p>
          </div>
        </div>

        <div className="overflow-x-auto mb-5">
          <table className="data-table">
            <thead>
              <tr>
                <th>Component</th>
                <th>Weight</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {RISK_WEIGHTS.map((r) => (
                <tr key={r.component}>
                  <td className="font-semibold text-[#F5F5F5]">{r.component}</td>
                  <td><span className="badge badge-new">{r.weight}</span></td>
                  <td className="text-[#888888]">{r.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <h4 className="text-sm font-semibold text-[#F5F5F5] mb-3">Severity Bands</h4>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {SEVERITY_BANDS.map((b) => (
            <div key={b.label} className="rounded-xl p-4 text-center bg-[#181818] border border-[#262626]">
              <div className="text-lg font-bold font-mono mb-1" style={{ color: b.color }}>{b.range}</div>
              <div className="text-xs font-bold uppercase tracking-wider mb-1.5" style={{ color: b.color }}>{b.label}</div>
              <div className="text-[10px] text-[#888888]">{b.desc}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Dataset Classes */}
      <section className="glass-panel p-6">
        <div className="flex items-center gap-2 mb-5">
          <Database size={16} className="text-[#FF6B00]" />
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">CIC-IDS2017 Dataset Classes</h3>
            <p className="text-xs text-[#888888] mt-0.5">{ALL_DATASET_CLASSES.length} classes · University of New Brunswick</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {ALL_DATASET_CLASSES.map((cls) => (
            <span key={cls} className="badge"
              style={{
                background: cls === 'BENIGN' ? 'rgba(136,136,136,0.15)' : 'rgba(229,9,20,0.15)',
                color: cls === 'BENIGN' ? '#888888' : '#FF3131',
                border: `1px solid ${cls === 'BENIGN' ? '#262626' : 'rgba(229,9,20,0.35)'}`,
                fontSize: '0.75rem', padding: '4px 12px',
              }}>
              {cls}
            </span>
          ))}
        </div>
        <div className="mt-4 p-3 rounded-lg text-xs text-[#888888] bg-[#181818] border border-[#262626]">
          Data source tags: <span className="badge badge-live ml-1">⬤ LIVE</span>
          <span className="badge badge-demo ml-2">◈ DEMO</span>
          <span className="badge badge-dataset ml-2">⊞ DATASET</span>
          <span className="ml-2">— Every event is tagged with its data provenance.</span>
        </div>
      </section>
    </div>
  );
}
