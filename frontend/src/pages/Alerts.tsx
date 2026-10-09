import { useState, useEffect, useCallback } from 'react';
import { Bell, RefreshCw, ChevronDown } from 'lucide-react';
import client from '../api/client';
import {
  SeverityBadge, DataSourceBadge, RiskScore, StatusBadge,
  Spinner, PageHeader
} from '../components/shared';

interface Alert {
  id: number;
  event_id: number;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  attack_type: string;
  severity: string;
  confidence: number;
  risk_score: number;
  status: string;
  description: string | null;
  occurrence_count: number;
  updated_by: string | null;
  updated_at: string;
}

const DEMO_ALERTS: Alert[] = [
  { id: 1, event_id: 1, timestamp: '2026-10-04 11:42:00', source_ip: '192.168.1.145', destination_ip: '10.0.0.5', attack_type: 'DDoS', severity: 'CRITICAL', confidence: 0.97, risk_score: 88, status: 'NEW', description: 'High-volume DDoS flood detected from internal source', occurrence_count: 3, updated_by: null, updated_at: '2026-10-04 11:42:00' },
  { id: 2, event_id: 4, timestamp: '2026-10-04 11:36:58', source_ip: '192.168.1.112', destination_ip: '10.0.0.5', attack_type: 'SSH-Patator', severity: 'HIGH', confidence: 0.85, risk_score: 61, status: 'INVESTIGATING', description: 'Brute-force SSH login attempt', occurrence_count: 1, updated_by: 'analyst', updated_at: '2026-10-04 11:45:00' },
  { id: 3, event_id: 5, timestamp: '2026-10-04 11:35:30', source_ip: '192.168.1.190', destination_ip: '10.0.0.5', attack_type: 'Bot', severity: 'CRITICAL', confidence: 0.96, risk_score: 84, status: 'NEW', description: null, occurrence_count: 7, updated_by: null, updated_at: '2026-10-04 11:35:30' },
  { id: 4, event_id: 3, timestamp: '2026-10-04 11:57:22', source_ip: '192.168.1.178', destination_ip: '10.0.0.5', attack_type: 'Web Attack-SQL Injection', severity: 'HIGH', confidence: 0.93, risk_score: 67, status: 'INVESTIGATING', description: 'SQL injection payload in HTTP request body', occurrence_count: 2, updated_by: 'analyst', updated_at: '2026-10-04 12:00:00' },
  { id: 5, event_id: 9, timestamp: '2026-10-04 11:54:52', source_ip: '192.168.1.43', destination_ip: '10.0.0.5', attack_type: 'DoS Hulk', severity: 'HIGH', confidence: 0.94, risk_score: 79, status: 'RESOLVED', description: 'Hulk DoS attack mitigated by firewall rule', occurrence_count: 1, updated_by: 'admin', updated_at: '2026-10-04 12:05:00' },
  { id: 6, event_id: 7, timestamp: '2026-10-04 11:55:43', source_ip: '192.168.1.35', destination_ip: '10.0.0.5', attack_type: 'Web Attack-XSS', severity: 'MEDIUM', confidence: 0.91, risk_score: 55, status: 'FALSE_POSITIVE', description: 'Confirmed false positive — WAF test payload', occurrence_count: 1, updated_by: 'analyst', updated_at: '2026-10-04 12:02:00' },
];

const STATUSES = ['All', 'NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
const SEVERITIES = ['All', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [isDemo, setIsDemo] = useState(false);
  const [status, setStatus] = useState('All');
  const [severity, setSeverity] = useState('All');
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const params: any = {};
      if (status !== 'All') params.status = status;
      if (severity !== 'All') params.severity = severity;
      const res = await client.get('/alerts', { params });
      setAlerts(res.data.items || res.data);
      setIsDemo(false);
    } catch {
      let filtered = DEMO_ALERTS;
      if (status !== 'All') filtered = filtered.filter(a => a.status === status);
      if (severity !== 'All') filtered = filtered.filter(a => a.severity === severity);
      setAlerts(filtered);
      setIsDemo(true);
    } finally {
      setLoading(false);
    }
  }, [status, severity]);

  useEffect(() => { fetchAlerts(); }, [fetchAlerts]);

  const updateStatus = async (alertId: number, newStatus: string) => {
    try {
      await client.patch(`/alerts/${alertId}/status`, { status: newStatus });
      fetchAlerts();
    } catch {
      // Demo: update locally
      setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, status: newStatus } : a));
    }
  };

  // Stats for top cards
  const newCount = alerts.filter(a => a.status === 'NEW').length;
  const investigatingCount = alerts.filter(a => a.status === 'INVESTIGATING').length;
  const criticalCount = alerts.filter(a => a.severity === 'CRITICAL').length;

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto fade-in">
      <PageHeader title="Alerts" subtitle="Security alert management · triage and workflow">
        {isDemo && <span className="badge badge-demo">◈ DEMO</span>}
        <button onClick={fetchAlerts} className="btn btn-ghost btn-sm">
          <RefreshCw size={13} />
          Refresh
        </button>
      </PageHeader>

      {/* Summary cards */}
      <div className="grid grid-cols-3 gap-4 mb-6">
        {[
          { label: 'New Alerts', value: newCount, color: '#FF3131', bg: '#111111', border: '#262626' },
          { label: 'Investigating', value: investigatingCount, color: '#FFB000', bg: '#111111', border: '#262626' },
          { label: 'Critical Severity', value: criticalCount, color: '#E50914', bg: '#111111', border: '#262626' },
        ].map(({ label, value, color, bg, border }) => (
          <div key={label} className="rounded-2xl p-5 flex items-center gap-4"
            style={{ background: bg, border: `1px solid ${border}` }}>
            <Bell size={20} style={{ color }} />
            <div>
              <div className="text-2xl font-bold font-mono" style={{ color }}>{value}</div>
              <div className="text-xs text-[#888888]">{label}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="glass-panel p-4 mb-5 flex gap-3 items-center flex-wrap">
        <select value={status} onChange={e => { setStatus(e.target.value); }}
          className="form-input form-select py-2 text-sm w-auto min-w-[160px]">
          {STATUSES.map(s => <option key={s} value={s}>{s === 'All' ? 'All Statuses' : s.replace('_', ' ')}</option>)}
        </select>
        <select value={severity} onChange={e => { setSeverity(e.target.value); }}
          className="form-input form-select py-2 text-sm w-auto min-w-[140px]">
          {SEVERITIES.map(s => <option key={s} value={s}>{s === 'All' ? 'All Severities' : s}</option>)}
        </select>
        {loading && <Spinner size={16} />}
        <span className="ml-auto text-xs text-[#888888]">{alerts.length} alerts</span>
      </div>

      {/* Alert cards */}
      <div className="space-y-3">
        {alerts.length === 0 && (
          <div className="glass-panel p-10 text-center text-[#888888] text-sm">
            No alerts match the selected filters.
          </div>
        )}
        {alerts.map((alert) => (
          <div key={alert.id} className="glass-panel overflow-hidden transition-all duration-200"
            style={{
              borderColor: alert.severity === 'CRITICAL' ? 'rgba(255,49,49,0.4)' :
                alert.severity === 'HIGH' ? 'rgba(255,107,0,0.3)' : '#262626'
            }}>
            {/* Alert row */}
            <div className="flex items-center gap-4 px-5 py-4 cursor-pointer"
              onClick={() => setExpandedId(expandedId === alert.id ? null : alert.id)}>
              <div className="flex-shrink-0">
                <SeverityBadge severity={alert.severity} />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-0.5">
                  <span className="text-sm font-semibold text-[#F5F5F5]">{alert.attack_type}</span>
                  {alert.occurrence_count > 1 && (
                    <span className="badge" style={{ background: 'rgba(255,176,0,0.15)', color: '#FFB000', border: '1px solid rgba(255,176,0,0.3)' }}>
                      ×{alert.occurrence_count}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-3 text-xs text-[#888888]">
                  <span className="font-mono">{alert.source_ip}</span>
                  <span>→</span>
                  <span className="font-mono">{alert.destination_ip}</span>
                  <span>·</span>
                  <span>{alert.timestamp}</span>
                </div>
              </div>
              <div className="flex items-center gap-3 flex-shrink-0">
                <StatusBadge status={alert.status} />
                <RiskScore score={alert.risk_score} />
                <ChevronDown size={14} className={`text-[#888888] transition-transform ${expandedId === alert.id ? 'rotate-180' : ''}`} />
              </div>
            </div>

            {/* Expanded detail */}
            {expandedId === alert.id && (
              <div className="border-t px-5 py-4 fade-in" style={{ borderColor: '#262626', background: '#080808' }}>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                  <div>
                    <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">Alert ID</p>
                    <p className="text-sm font-mono text-[#F5F5F5]">#{alert.id}</p>
                  </div>
                  <div>
                    <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">Confidence</p>
                    <p className="text-sm font-mono text-[#F5F5F5]">{(alert.confidence * 100).toFixed(1)}%</p>
                  </div>
                  <div>
                    <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">Updated By</p>
                    <p className="text-sm text-[#F5F5F5]">{alert.updated_by || '—'}</p>
                  </div>
                  <div>
                    <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">Last Updated</p>
                    <p className="text-sm font-mono text-[#F5F5F5]">{alert.updated_at}</p>
                  </div>
                </div>
                {alert.description && (
                  <p className="text-sm text-[#888888] mb-4 p-3 rounded-lg bg-[#111111] border border-[#262626]">
                    {alert.description}
                  </p>
                )}
                {/* Status actions */}
                <div className="flex items-center gap-2">
                  <span className="text-xs text-[#888888] mr-1">Update status:</span>
                  {['NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'].map(s => (
                    <button key={s} onClick={() => updateStatus(alert.id, s)}
                      disabled={alert.status === s}
                      className={`btn btn-sm ${alert.status === s ? 'btn-primary' : 'btn-ghost'}`}>
                      {s.replace('_', ' ')}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
