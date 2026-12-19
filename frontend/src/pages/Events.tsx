import { trafficMessage } from '../api/traffic';
import { useState, useEffect, useCallback } from 'react';
import { Search, Filter, RefreshCw, ChevronLeft, ChevronRight } from 'lucide-react';
import client from '../api/client';
import {
  SeverityBadge, DataSourceBadge, RiskScore, Spinner, PageHeader, EmptyState
} from '../components/shared';

interface TrafficEvent {
  id: number;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  packet_count: number;
  byte_count: number;
  prediction: string;
  attack_type: string | null;
  confidence: number;
  risk_score: number;
  severity: string;
  data_source: string;
  model_version: string;
}

interface PaginatedEvents {
  items: TrafficEvent[];
  total: number;
  page: number;
  pages: number;
}

const ALL_ATTACK_TYPES = [
  'All Types', 'BENIGN', 'DDoS', 'DoS Hulk', 'DoS GoldenEye', 'DoS Slowloris',
  'DoS SlowHTTPTest', 'FTP-Patator', 'SSH-Patator', 'PortScan', 'Bot',
  'Infiltration', 'Web Attack-Brute Force', 'Web Attack-XSS', 'Web Attack-SQL Injection',
];
const SEVERITIES = ['All', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const DATA_SOURCES = ['All', 'live', 'demo', 'dataset'];
const PAGE_SIZE = 10;

export default function EventsPage() {
  const [data, setData] = useState<PaginatedEvents | null>(null);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('All');
  const [attackType, setAttackType] = useState('All Types');
  const [dataSource, setDataSource] = useState('All');

  const fetchEvents = useCallback(async () => {
    setLoading(true);
    try {
      const params: any = { page, page_size: PAGE_SIZE };
      if (severity !== 'All') params.severity = severity;
      if (attackType !== 'All Types') params.attack_type = attackType;
      if (dataSource !== 'All') params.data_source = dataSource;
      if (search) params.source_ip = search;

      const res = await client.get('/events', { params });
      setData(res.data);
      setFailed(false);
    } catch {
      setData(null);
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }, [page, severity, attackType, dataSource, search]);

  useEffect(() => { fetchEvents(); }, [fetchEvents]);

  const handleFilterChange = (setter: (v: string) => void) => (v: string) => {
    setter(v);
    setPage(1);
  };

  const filtered = Boolean(search) || severity !== 'All' || attackType !== 'All Types' || dataSource !== 'All';
  const message = trafficMessage(failed, data?.items.length ?? null, filtered);

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto page-enter">
      <PageHeader title="Security Events" subtitle="All traffic events · Stage 1 + Stage 2 AI pipeline results">

        <button onClick={fetchEvents} className="btn btn-ghost btn-sm">
          <RefreshCw size={13} />
          Refresh
        </button>
      </PageHeader>

      {/* Filters */}
      <div className="glass-panel p-4 mb-6 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[200px]">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#888888]" />
          <input
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            placeholder="Search source IP..."
            className="form-input pl-9 py-2 text-sm"
          />
        </div>

        <div className="flex items-center gap-2 flex-shrink-0">
          <Filter size={13} className="text-[#888888]" />
          <span className="text-xs text-[#888888]">Filters:</span>
        </div>

        <select value={severity} onChange={(e) => handleFilterChange(setSeverity)(e.target.value)}
          className="form-input form-select py-2 text-sm w-auto min-w-[130px]">
          {SEVERITIES.map(s => <option key={s} value={s}>{s === 'All' ? 'All Severities' : s}</option>)}
        </select>

        <select value={attackType} onChange={(e) => handleFilterChange(setAttackType)(e.target.value)}
          className="form-input form-select py-2 text-sm w-auto min-w-[200px]">
          {ALL_ATTACK_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
        </select>

        <select value={dataSource} onChange={(e) => handleFilterChange(setDataSource)(e.target.value)}
          className="form-input form-select py-2 text-sm w-auto min-w-[140px]">
          {DATA_SOURCES.map(s => <option key={s} value={s}>{s === 'All' ? 'All Sources' : s.toUpperCase()}</option>)}
        </select>
      </div>

      {/* Table */}
      <div className="glass-panel overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3 border-b border-[#262626]">
          <div className="text-xs text-[#888888]">
            {data ? `${data.total.toLocaleString()} events · page ${data.page} of ${data.pages}` : '—'}
          </div>
          {loading && <Spinner size={14} />}
        </div>

        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Timestamp</th>
                <th>Source IP</th>
                <th>Dest IP</th>
                <th>Protocol</th>
                <th>Packets</th>
                <th>Bytes</th>
                <th>Prediction</th>
                <th>Attack Type</th>
                <th>Severity</th>
                <th>Source</th>
                <th>Conf.</th>
                <th className="text-right">Risk</th>
              </tr>
            </thead>
            <tbody>
              {!data || data.items.length === 0
                ? <EmptyState message={loading ? 'Loading events…' : message ?? ''} />
                : data.items.map((e) => (
                  <tr key={e.id}>
                    <td className="font-mono text-xs text-[#888888]">#{e.id}</td>
                    <td className="font-mono text-xs text-[#888888] whitespace-nowrap">{e.timestamp}</td>
                    <td className="font-mono text-xs text-[#F5F5F5]">{e.source_ip}</td>
                    <td className="font-mono text-xs text-[#888888]">{e.destination_ip}</td>
                    <td className="font-mono text-xs">{e.protocol}</td>
                    <td className="font-mono text-xs tabular-nums">{e.packet_count?.toLocaleString()}</td>
                    <td className="font-mono text-xs tabular-nums">{e.byte_count?.toLocaleString()}</td>
                    <td>
                      <span className={`badge ${e.prediction === 'MALICIOUS' ? 'badge-critical' : 'badge-low'}`}>
                        {e.prediction === 'MALICIOUS' ? (
                          <><span className="w-1.5 h-1.5 rounded-full bg-[#FF3131] inline-block" /> MALICIOUS</>
                        ) : (
                          <><span className="w-1.5 h-1.5 rounded-full bg-[#888888] inline-block" /> BENIGN</>
                        )}
                      </span>
                    </td>
                    <td className="text-xs max-w-[160px]">
                      <span className="truncate block" title={e.attack_type || '—'}>
                        {e.attack_type || <span className="text-[#888888]">—</span>}
                      </span>
                    </td>
                    <td><SeverityBadge severity={e.severity} /></td>
                    <td><DataSourceBadge source={e.data_source} /></td>
                    <td className="font-mono text-xs tabular-nums text-[#888888]">
                      {e.confidence != null ? (e.confidence * 100).toFixed(1) + '%' : '—'}
                    </td>
                    <td className="text-right"><RiskScore score={e.risk_score} /></td>
                  </tr>
                ))
              }
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {data && data.pages > 1 && (
          <div className="flex items-center justify-between px-5 py-3 border-t border-[#262626]">
            <span className="text-xs text-[#888888]">
              Showing {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, data.total)} of {data.total}
            </span>
            <div className="flex items-center gap-2">
              <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
                className="btn btn-ghost btn-sm">
                <ChevronLeft size={13} /> Prev
              </button>
              {[...Array(Math.min(5, data.pages))].map((_, i) => {
                const p = Math.max(1, Math.min(page - 2, data.pages - 4)) + i;
                return (
                  <button key={p} onClick={() => setPage(p)}
                    className={`btn btn-sm ${p === page ? 'btn-primary' : 'btn-ghost'}`}>
                    {p}
                  </button>
                );
              })}
              <button onClick={() => setPage(p => Math.min(data.pages, p + 1))} disabled={page === data.pages}
                className="btn btn-ghost btn-sm">
                Next <ChevronRight size={13} />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
