import { useState, useEffect, useCallback } from 'react';
import { Bell, RefreshCw, ChevronDown, ChevronLeft, ChevronRight } from 'lucide-react';
import client from '../api/client';
import {
  SeverityBadge, DataSourceBadge, RiskScore, StatusBadge,
  Spinner, PageHeader,
} from '../components/shared';

interface Alert {
  id: number;
  event_id: number;
  timestamp: string;
  last_seen_at: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  attack_type: string | null;
  severity: string;
  confidence: number | null;
  risk_score: number;
  status: string;
  description: string | null;
  occurrence_count: number;
  updated_by: string | null;
  updated_at: string | null;
}

interface PaginatedAlerts {
  items: Alert[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

interface RiskComponent {
  raw: number;
  normalized: number;
  weight: number;
  contribution: number;
}

interface AuditEntry {
  id: number;
  timestamp: string;
  username: string | null;
  old_status: string;
  new_status: string;
  note: string | null;
}

interface AlertDetail {
  alert: Alert;
  event: {
    id: number;
    timestamp: string;
    data_source: string;
    prediction: string;
    risk_score: number;
  } | null;
  risk_components: Record<string, number | RiskComponent> | null;
  audit_history: AuditEntry[];
}

const STATUSES = ['All', 'NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
const SEVERITIES = ['All', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const PAGE_SIZE = 10;

export default function AlertsPage() {
  const [data, setData] = useState<PaginatedAlerts | null>(null);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [status, setStatus] = useState('All');
  const [severity, setSeverity] = useState('All');
  const [page, setPage] = useState(1);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<AlertDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState('');

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const params: { page: number; page_size: number; status?: string; severity?: string } =
        { page, page_size: PAGE_SIZE };
      if (status !== 'All') params.status = status;
      if (severity !== 'All') params.severity = severity;
      const res = await client.get<PaginatedAlerts>('/alerts', { params });
      setData(res.data);
      setFailed(false);
      if (res.data.pages < page) setPage(res.data.pages);
    } catch {
      setData(null);
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }, [page, severity, status]);

  useEffect(() => { void fetchAlerts(); }, [fetchAlerts]);

  useEffect(() => {
    if (expandedId === null) {
      setDetail(null);
      setDetailError(null);
      return;
    }
    let cancelled = false;
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    void client.get<AlertDetail>(`/alerts/${expandedId}`)
      .then(res => { if (!cancelled) setDetail(res.data); })
      .catch(() => { if (!cancelled) setDetailError('Unable to load alert evidence and audit history.'); })
      .finally(() => { if (!cancelled) setDetailLoading(false); });
    return () => { cancelled = true; };
  }, [expandedId]);

  const toggleExpanded = (id: number) => {
    setExpandedId(current => current === id ? null : id);
    setNote('');
    setActionError(null);
  };

  const updateStatus = async (alertId: number, newStatus: string, currentStatus: string) => {
    if (saving || (newStatus === currentStatus && !note.trim())) return;
    setSaving(true);
    setActionError(null);
    try {
      await client.patch(`/alerts/${alertId}/status`, {
        status: newStatus, note: note.trim() || null,
      });
      setNote('');
      const [result] = await Promise.all([
        client.get<AlertDetail>(`/alerts/${alertId}`),
        fetchAlerts(),
      ]);
      setDetail(result.data);
    } catch {
      setActionError('Status update failed. No change was confirmed by the server.');
    } finally {
      setSaving(false);
    }
  };

  // These counters describe only the currently loaded page, not the entire database.
  const alerts = data?.items ?? [];
  const newCount = alerts.filter(a => a.status === 'NEW').length;
  const investigatingCount = alerts.filter(a => a.status === 'INVESTIGATING').length;
  const criticalCount = alerts.filter(a => a.severity === 'CRITICAL').length;
  const filtered = status !== 'All' || severity !== 'All';

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto page-enter">
      <PageHeader title="Alerts" subtitle="Security alert management · triage and workflow">
        {failed && <span className="badge badge-critical">Backend unavailable</span>}
        <button onClick={() => void fetchAlerts()} className="btn btn-ghost btn-sm">
          <RefreshCw size={13} /> Refresh
        </button>
      </PageHeader>

      <div className="grid grid-cols-3 gap-4 mb-6">
        {[
          { label: 'New · This Page', value: newCount, color: '#FF3131' },
          { label: 'Investigating · This Page', value: investigatingCount, color: '#FFB000' },
          { label: 'Critical · This Page', value: criticalCount, color: '#E50914' },
        ].map(({ label, value, color }) => (
          <div key={label} className="rounded-2xl p-5 flex items-center gap-4 bg-[#111111] border border-[#262626]">
            <Bell size={20} style={{ color }} />
            <div>
              <div className="text-2xl font-bold font-mono" style={{ color }}>{value}</div>
              <div className="text-xs text-[#888888]">{label}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="glass-panel p-4 mb-5 flex gap-3 items-center flex-wrap">
        <select value={status} onChange={e => { setStatus(e.target.value); setPage(1); setExpandedId(null); }}
          className="form-input form-select py-2 text-sm w-auto min-w-[160px]">
          {STATUSES.map(s => <option key={s} value={s}>{s === 'All' ? 'All Statuses' : s.replace('_', ' ')}</option>)}
        </select>
        <select value={severity} onChange={e => { setSeverity(e.target.value); setPage(1); setExpandedId(null); }}
          className="form-input form-select py-2 text-sm w-auto min-w-[140px]">
          {SEVERITIES.map(s => <option key={s} value={s}>{s === 'All' ? 'All Severities' : s}</option>)}
        </select>
        {loading && <Spinner size={16} />}
        <span className="ml-auto text-xs text-[#888888]">
          {data ? `${data.total.toLocaleString()} matching alerts · page ${data.page} of ${data.pages}` : '—'}
        </span>
      </div>

      {failed && (
        <p role="alert" className="mb-5 text-sm text-[#FF6B00]">
          Cannot reach the Intrusence backend. Alert data and status changes are unavailable.
        </p>
      )}

      <div className="space-y-3 reveal-stagger">
        {!loading && !failed && alerts.length === 0 && (
          <div className="glass-panel p-10 text-center text-[#888888] text-sm">
            {filtered ? 'No alerts match the selected filters.' : 'No alerts yet. Run the traffic simulation to analyze demo events.'}
          </div>
        )}
        {alerts.map(alert => (
          <div key={alert.id} className="glass-panel overflow-hidden alert-card"
            style={{
              borderColor: alert.severity === 'CRITICAL' ? 'rgba(255,49,49,0.4)' :
                alert.severity === 'HIGH' ? 'rgba(255,107,0,0.3)' : '#262626',
            }}>
            <button type="button" aria-expanded={expandedId === alert.id}
              onClick={() => toggleExpanded(alert.id)}
              className="flex items-center gap-4 px-5 py-4 w-full text-left hover:bg-[#181818] transition-colors">
              <span className="flex-shrink-0"><SeverityBadge severity={alert.severity} /></span>
              <span className="flex-1 min-w-0">
                <span className="flex items-center flex-wrap gap-2 mb-0.5">
                  <span className="text-sm font-semibold text-[#F5F5F5]">{alert.attack_type || 'Unknown attack'}</span>
                  <span className="badge badge-demo" title="Total matching events aggregated into this alert">
                    ×{alert.occurrence_count || 1} occurrences
                  </span>
                </span>
                <span className="flex items-center flex-wrap gap-3 text-xs text-[#888888]">
                  <span className="font-mono">{alert.source_ip || 'Unknown IP'}</span>
                  <span>→</span>
                  <span className="font-mono">{alert.destination_ip || '—'}</span>
                  <span>·</span>
                  <span>Last seen {alert.last_seen_at || alert.timestamp}</span>
                </span>
              </span>
              <span className="flex items-center gap-3 flex-shrink-0">
                <StatusBadge status={alert.status} />
                <RiskScore score={alert.risk_score} />
                <ChevronDown size={14} className={`text-[#888888] transition-transform ${expandedId === alert.id ? 'rotate-180' : ''}`} />
              </span>
            </button>

            {expandedId === alert.id && (
              <div className="border-t px-5 py-4 fade-in" style={{ borderColor: '#262626', background: '#080808' }}>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                  {[
                    ['Alert ID', `#${alert.id}`],
                    ['Occurrences', String(alert.occurrence_count || 1)],
                    ['Confidence', alert.confidence == null ? '—' : `${(alert.confidence * 100).toFixed(1)}%`],
                    ['Last Updated', alert.updated_at || '—'],
                  ].map(([label, value]) => (
                    <div key={label}>
                      <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">{label}</p>
                      <p className="text-sm font-mono text-[#F5F5F5]">{value}</p>
                    </div>
                  ))}
                </div>
                {alert.description && <p className="text-sm text-[#888888] mb-4 p-3 rounded-lg bg-[#111111] border border-[#262626]">{alert.description}</p>}

                {detailLoading && <div className="flex items-center gap-2 text-xs text-[#888888] mb-4"><Spinner size={14} /> Loading evidence and audit history…</div>}
                {detailError && <p role="alert" className="text-xs text-[#FF6B00] mb-4">{detailError}</p>}
                {detail?.alert.id === alert.id && (
                  <>
                    <div className="rounded-xl border border-[#262626] bg-[#111111] p-4 mb-4">
                      <h4 className="text-xs font-semibold text-[#F5F5F5] mb-2">Representative Event &amp; Risk Breakdown</h4>
                      {detail.event ? (
                        <>
                          <div className="flex flex-wrap items-center gap-3 text-xs text-[#888888] mb-3">
                            <span>Event #{detail.event.id}</span>
                            <span>{detail.event.timestamp}</span>
                            <DataSourceBadge source={detail.event.data_source} />
                            <span>Risk: <RiskScore score={detail.event.risk_score} /></span>
                          </div>
                          {detail.risk_components && (
                            <div className="overflow-x-auto">
                              <table className="data-table">
                                <thead><tr><th>Component</th><th>Raw</th><th>Normalized</th><th>Weight</th><th>Contribution</th></tr></thead>
                                <tbody>
                                  {Object.entries(detail.risk_components).map(([key, value]) => {
                                    const component = typeof value === 'number'
                                      ? { raw: null, normalized: value, weight: null, contribution: null }
                                      : value;
                                    return (
                                      <tr key={key}>
                                        <td>{key.replace(/_/g, ' ')}</td>
                                        <td>{component.raw ?? '—'}</td>
                                        <td>{component.normalized}</td>
                                        <td>{component.weight === null ? '—' : `${(component.weight * 100).toFixed(0)}%`}</td>
                                        <td>{component.contribution ?? '—'}</td>
                                      </tr>
                                    );
                                  })}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </>
                      ) : <p className="text-xs text-[#888888]">Associated event unavailable.</p>}
                    </div>

                    <div className="rounded-xl border border-[#262626] bg-[#111111] p-4 mb-4">
                      <h4 className="text-xs font-semibold text-[#F5F5F5] mb-3">Audit Timeline</h4>
                      {detail.audit_history.length === 0
                        ? <p className="text-xs text-[#888888]">No status changes or notes recorded.</p>
                        : <ol className="space-y-3">
                          {detail.audit_history.map(entry => (
                            <li key={entry.id} className="border-l-2 border-[#E50914] pl-3">
                              <p className="text-xs font-semibold text-[#F5F5F5]">
                                {entry.old_status.replace(/_/g, ' ')} → {entry.new_status.replace(/_/g, ' ')}
                              </p>
                              <p className="text-[11px] text-[#888888]">
                                {entry.username || 'Unknown user'} · {entry.timestamp}
                              </p>
                              {entry.note && <p className="text-xs text-[#F5F5F5] mt-1 whitespace-pre-wrap">{entry.note}</p>}
                            </li>
                          ))}
                        </ol>}
                    </div>
                  </>
                )}

                <label htmlFor={`alert-note-${alert.id}`} className="block text-xs text-[#888888] mb-2">
                  Optional audit note (up to 2,000 characters)
                </label>
                <textarea id={`alert-note-${alert.id}`} value={note}
                  onChange={e => setNote(e.target.value)}
                  maxLength={2000} rows={2}
                  placeholder="Investigation notes, reason for resolution, evidence…"
                  className="form-input mb-3" />
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs text-[#888888] mr-1">Update status:</span>
                  {['NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'].map(next => (
                    <button key={next} type="button"
                      onClick={() => void updateStatus(alert.id, next, alert.status)}
                      disabled={saving || (alert.status === next && !note.trim())}
                      className={`btn btn-sm ${alert.status === next ? 'btn-primary' : 'btn-ghost'}`}>
                      {next.replace('_', ' ')}
                    </button>
                  ))}
                  {saving && <Spinner size={14} />}
                </div>
                {actionError && <p role="alert" className="text-xs text-[#FF6B00] mt-3">{actionError}</p>}
              </div>
            )}
          </div>
        ))}
      </div>

      {data && data.pages > 1 && (
        <div className="flex items-center justify-between mt-6 p-4 glass-panel">
          <p className="text-xs text-[#888888]">
            Showing {(data.page - 1) * data.page_size + 1}–{Math.min(data.page * data.page_size, data.total)} of {data.total} alerts
          </p>
          <div className="flex items-center gap-2">
            <button type="button" className="btn btn-ghost btn-sm"
              disabled={data.page <= 1} onClick={() => { setPage(p => Math.max(1, p - 1)); setExpandedId(null); }}>
              <ChevronLeft size={13} /> Prev
            </button>
            <span className="text-xs font-mono text-[#888888]">{data.page} / {data.pages}</span>
            <button type="button" className="btn btn-ghost btn-sm"
              disabled={data.page >= data.pages} onClick={() => { setPage(p => p + 1); setExpandedId(null); }}>
              Next <ChevronRight size={13} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
