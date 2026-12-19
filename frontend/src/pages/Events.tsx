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

// Demo data
const DEMO_EVENTS: PaginatedEvents = {
  total: 130,
  page: 1,
  pages: 13,
  items: [
    { id: 1, timestamp: '2026-10-04 11:58:01', source_ip: '192.168.1.145', destination_ip: '10.0.0.5', protocol: 'TCP', packet_count: 4250, byte_count: 185000, prediction: 'MALICIOUS', attack_type: 'DDoS', confidence: 0.97, risk_score: 88, severity: 'CRITICAL', data_source: 'demo', model_version: 'v1.0' },
    { id: 2, timestamp: '2026-10-04 11:57:43', source_ip: '192.168.1.132', destination_ip: '10.0.0.5', protocol: 'TCP', packet_count: 320, byte_count: 12000, prediction: 'MALICIOUS', attack_type: 'PortScan', confidence: 0.89, risk_score: 42, severity: 'MEDIUM', data_source: 'dataset', model_version: 'v1.0' },
    { id: 3, timestamp: '2026-10-04 11:57:22', source_ip: '192.168.1.178', destination_ip: '10.0.0.5', protocol: 'HTTP', packet_count: 45, byte_count: 3200, prediction: 'MALICIOUS', attack_type: 'Web Attack-SQL Injection', confidence: 0.93, risk_score: 67, severity: 'HIGH', data_source: 'demo', model_version: 'v1.0' },
    { id: 4, timestamp: '2026-10-04 11:56:58', source_ip: '192.168.1.112', destination_ip: '10.0.0.5', protocol: 'SSH', packet_count: 1200, byte_count: 54000, prediction: 'MALICIOUS', attack_type: 'SSH-Patator', confidence: 0.85, risk_score: 61, severity: 'HIGH', data_source: 'demo', model_version: 'v1.0' },
    { id: 5, timestamp: '2026-10-04 11:56:30', source_ip: '192.168.1.190', destination_ip: '10.0.0.5', protocol: 'TCP', packet_count: 2800, byte_count: 120000, prediction: 'MALICIOUS', attack_type: 'Bot', confidence: 0.96, risk_score: 84, severity: 'CRITICAL', data_source: 'demo', model_version: 'v1.0' },
    { id: 6, timestamp: '2026-10-04 11:56:01', source_ip: '192.168.1.22', destination_ip: '10.0.0.5', protocol: 'TCP', packet_count: 12, byte_count: 800, prediction: 'BENIGN', attack_type: null, confidence: 0.98, risk_score: 0, severity: 'LOW', data_source: 'demo', model_version: 'v1.0' },
    { id: 7, timestamp: '2026-10-04 11:55:43', source_ip: '192.168.1.35', destination_ip: '10.0.0.5', protocol: 'HTTP', packet_count: 22, byte_count: 1100, prediction: 'MALICIOUS', attack_type: 'Web Attack-XSS', confidence: 0.91, risk_score: 55, severity: 'MEDIUM', data_source: 'dataset', model_version: 'v1.0' },
    { id: 8, timestamp: '2026-10-04 11:55:10', source_ip: '192.168.1.167', destination_ip: '10.0.0.5', protocol: 'FTP', packet_count: 890, byte_count: 34500, prediction: 'MALICIOUS', attack_type: 'FTP-Patator', confidence: 0.87, risk_score: 58, severity: 'MEDIUM', data_source: 'dataset', model_version: 'v1.0' },
    { id: 9, timestamp: '2026-10-04 11:54:52', source_ip: '192.168.1.43', destination_ip: '10.0.0.5', protocol: 'UDP', packet_count: 3600, byte_count: 210000, prediction: 'MALICIOUS', attack_type: 'DoS Hulk', confidence: 0.94, risk_score: 79, severity: 'HIGH', data_source: 'demo', model_version: 'v1.0' },
    { id: 10, timestamp: '2026-10-04 11:54:20', source_ip: '192.168.1.88', destination_ip: '10.0.0.5', protocol: 'TCP', packet_count: 18, byte_count: 980, prediction: 'BENIGN', attack_type: null, confidence: 0.99, risk_score: 0, severity: 'LOW', data_source: 'demo', model_version: 'v1.0' },
  ],
};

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
  const [isDemo, setIsDemo] = useState(false);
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
      setIsDemo(false);
    } catch {
      setData({ items: [], total: 0, page, pages: 1 });
      setIsDemo(true);
    } finally {
      setLoading(false);
    }
  }, [page, severity, attackType, dataSource, search]);

  useEffect(() => { fetchEvents(); }, [fetchEvents]);

  const handleFilterChange = (setter: (v: string) => void) => (v: string) => {
    setter(v);
    setPage(1);
  };

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto page-enter">
      <PageHeader title="Security Events" subtitle="All traffic events · Stage 1 + Stage 2 AI pipeline results">
        {isDemo && <span className="badge badge-demo">Backend unavailable</span>}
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
                ? <EmptyState message="No events match your filters." />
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
                      {e.confidence ? (e.confidence * 100).toFixed(1) + '%' : '—'}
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
