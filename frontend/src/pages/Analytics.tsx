import { useState, useEffect } from 'react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend, BarChart, Bar, RadarChart, Radar,
  PolarGrid, PolarAngleAxis, PolarRadiusAxis
} from 'recharts';
import { BarChart3, RefreshCw, TrendingUp, PieChart as PieIcon, Radar as RadarIcon } from 'lucide-react';
import client from '../api/client';
import { getThreatColor, CHART_TOOLTIP_STYLE, Spinner, PageHeader } from '../components/shared';

// Demo analytics data
const DEMO_THREAT_PIE = [
  { name: 'DDoS', value: 87 },
  { name: 'DoS Hulk', value: 52 },
  { name: 'PortScan', value: 43 },
  { name: 'Bot', value: 29 },
  { name: 'Web Attack-SQL Injection', value: 18 },
  { name: 'SSH-Patator', value: 14 },
  { name: 'FTP-Patator', value: 11 },
  { name: 'Web Attack-XSS', value: 9 },
  { name: 'Infiltration', value: 6 },
  { name: 'Web Attack-Brute Force', value: 5 },
];

const DEMO_HOURLY = Array.from({ length: 24 }, (_, i) => ({
  hour: `${String(i).padStart(2, '0')}:00`,
  benign: Math.floor(Math.random() * 3000 + 500),
  malicious: Math.floor(Math.random() * 200 + 10),
  risk: Math.floor(Math.random() * 80 + 5),
}));

const DEMO_SEVERITY_TREND = [
  { time: '08:00', critical: 2, high: 5, medium: 12, low: 45 },
  { time: '09:00', critical: 4, high: 8, medium: 18, low: 52 },
  { time: '10:00', critical: 1, high: 12, medium: 25, low: 60 },
  { time: '11:00', critical: 7, high: 15, medium: 22, low: 48 },
  { time: '12:00', critical: 3, high: 9, medium: 16, low: 55 },
  { time: '13:00', critical: 5, high: 11, medium: 20, low: 62 },
  { time: '14:00', critical: 2, high: 7, medium: 14, low: 58 },
  { time: '15:00', critical: 8, high: 18, medium: 28, low: 70 },
];

const DEMO_RADAR = [
  { subject: 'DDoS', A: 85 },
  { subject: 'DoS', A: 65 },
  { subject: 'PortScan', A: 40 },
  { subject: 'Bot', A: 55 },
  { subject: 'Web Attack', A: 35 },
  { subject: 'Brute Force', A: 48 },
  { subject: 'Infiltration', A: 20 },
];

const CUSTOM_PIE_LABEL = ({ cx, cy, midAngle, innerRadius, outerRadius, percent }: any) => {
  if (percent < 0.05) return null;
  const RADIAN = Math.PI / 180;
  const r = innerRadius + (outerRadius - innerRadius) * 0.5;
  const x = cx + r * Math.cos(-midAngle * RADIAN);
  const y = cy + r * Math.sin(-midAngle * RADIAN);
  return (
    <text x={x} y={y} fill="#F5F5F5" textAnchor="middle" dominantBaseline="central" fontSize="10" fontWeight="600">
      {(percent * 100).toFixed(0)}%
    </text>
  );
};

export default function AnalyticsPage() {
  const [threatDist, setThreatDist] = useState<typeof DEMO_THREAT_PIE>([]);
  const [hourly, setHourly] = useState<typeof DEMO_HOURLY>([]);
  const [severityTrend, setSeverityTrend] = useState<typeof DEMO_SEVERITY_TREND>([]);
  const [radarData, setRadarData] = useState<typeof DEMO_RADAR>([]);
  const [loading, setLoading] = useState(false);
  const [isDemo, setIsDemo] = useState(false);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [td, hr, sv, rd] = await Promise.all([
        client.get('/analytics/threat-distribution'),
        client.get('/analytics/hourly'),
        client.get('/analytics/severity-trend'),
        client.get('/analytics/radar'),
      ]);

      setThreatDist(td.data);
      setHourly(hr.data);
      setSeverityTrend(sv.data);
      setRadarData(rd.data);
      setIsDemo(false);
    } catch {
      setThreatDist([]);
      setHourly([]);
      setSeverityTrend([]);
      setRadarData([]);
      setIsDemo(true);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchData(); }, []);

  const totalThreats = threatDist.reduce((s, d) => s + d.value, 0);

  return (
    <div className="p-8 pb-20 max-w-screen-2xl mx-auto page-enter">
      <PageHeader title="Analytics" subtitle="Threat intelligence · statistical breakdown · trend analysis">
        {isDemo && <span className="badge badge-demo">Backend unavailable</span>}
        <button onClick={fetchData} disabled={loading} className="btn btn-ghost btn-sm">
          {loading ? <Spinner size={13} /> : <RefreshCw size={13} />}
          Refresh
        </button>
      </PageHeader>

      {/* ── Row 1: Pie + Radar ────────────────────────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 mb-5 reveal-stagger">
        {/* Pie chart */}
        <div className="glass-panel p-6">
          <div className="flex items-center gap-2 mb-5">
            <PieIcon size={16} className="text-[#FF6B00]" />
            <div>
              <h3 className="text-base font-semibold text-[#F5F5F5]">Attack Class Distribution</h3>
              <p className="text-xs text-[#888888] mt-0.5">CIC-IDS2017 · {totalThreats.toLocaleString()} total detections</p>
            </div>
          </div>
          <div className="h-[320px]">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={threatDist} cx="50%" cy="50%"
                  outerRadius={110} innerRadius={55}
                  dataKey="value" labelLine={false} label={CUSTOM_PIE_LABEL}>
                  {threatDist.map((entry) => (
                    <Cell key={entry.name} fill={getThreatColor(entry.name)} />
                  ))}
                </Pie>
                <Tooltip {...CHART_TOOLTIP_STYLE}
                  formatter={(v: any, name: any) => [`${v} (${((v / totalThreats) * 100).toFixed(1)}%)`, name]} />
                <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: '11px', color: '#888888' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Radar chart */}
        <div className="glass-panel p-6">
          <div className="flex items-center gap-2 mb-5">
            <RadarIcon size={16} className="text-[#E50914]" />
            <div>
              <h3 className="text-base font-semibold text-[#F5F5F5]">Threat Category Coverage</h3>
              <p className="text-xs text-[#888888] mt-0.5">Detection coverage across attack families</p>
            </div>
          </div>
          <div className="h-[320px]">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={radarData} cx="50%" cy="50%" outerRadius={110}>
                <PolarGrid stroke="#262626" />
                <PolarAngleAxis dataKey="subject" tick={{ fill: '#888888', fontSize: 11 }} />
                <PolarRadiusAxis angle={30} domain={[0, 100]} tick={{ fill: '#888888', fontSize: 10 }} />
                <Radar name="Detections" dataKey="A" stroke="#E50914" fill="#E50914" fillOpacity={0.25} strokeWidth={2} />
                <Tooltip {...CHART_TOOLTIP_STYLE} />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* ── Row 2: Hourly traffic area chart ───────────────────────── */}
      <div className="glass-panel p-6 mb-5 scanline-container">
        <div className="flex items-center gap-2 mb-5">
          <TrendingUp size={16} className="text-[#FF3131]" />
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">24h Traffic Volume</h3>
            <p className="text-xs text-[#888888] mt-0.5">Benign vs malicious flows per hour</p>
          </div>
        </div>
        <div className="h-[240px]">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={hourly} margin={{ top: 5, right: 5, left: -25, bottom: 0 }}>
              <defs>
                <linearGradient id="benignGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#888888" stopOpacity={0.2} />
                  <stop offset="100%" stopColor="#888888" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="maliciousGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#FF3131" stopOpacity={0.4} />
                  <stop offset="100%" stopColor="#FF3131" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#262626" vertical={false} />
              <XAxis dataKey="hour" stroke="#888888" fontSize={10} tickLine={false} axisLine={false} />
              <YAxis stroke="#888888" fontSize={10} tickLine={false} axisLine={false} />
              <Tooltip {...CHART_TOOLTIP_STYLE} />
              <Area type="monotone" dataKey="benign" name="Benign" stroke="#888888" strokeWidth={2}
                fill="url(#benignGrad)" dot={false} />
              <Area type="monotone" dataKey="malicious" name="Malicious" stroke="#FF3131" strokeWidth={2}
                fill="url(#maliciousGrad)" dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* ── Row 3: Severity stacked bar ─────────────────────────────── */}
      <div className="glass-panel p-6">
        <div className="flex items-center gap-2 mb-5">
          <BarChart3 size={16} className="text-[#FFB000]" />
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">Severity Distribution Over Time</h3>
            <p className="text-xs text-[#888888] mt-0.5">Stacked by severity band · last 8 hours</p>
          </div>
        </div>
        <div className="h-[240px]">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityTrend} margin={{ top: 5, right: 5, left: -25, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#262626" vertical={false} />
              <XAxis dataKey="time" stroke="#888888" fontSize={11} tickLine={false} axisLine={false} />
              <YAxis stroke="#888888" fontSize={11} tickLine={false} axisLine={false} />
              <Tooltip {...CHART_TOOLTIP_STYLE} />
              <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: '11px', color: '#888888' }} />
              <Bar dataKey="critical" name="Critical" stackId="a" fill="#FF3131" radius={[0,0,0,0]} />
              <Bar dataKey="high" name="High" stackId="a" fill="#FF6B00" />
              <Bar dataKey="medium" name="Medium" stackId="a" fill="#FFB000" />
              <Bar dataKey="low" name="Low" stackId="a" fill="#888888" radius={[4,4,0,0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="mt-4 flex flex-wrap gap-4">
          {[
            { label: '0–29 LOW', color: '#888888' }, { label: '30–59 MEDIUM', color: '#FFB000' },
            { label: '60–79 HIGH', color: '#FF6B00' }, { label: '80–100 CRITICAL', color: '#FF3131' },
          ].map(({ label, color }) => (
            <div key={label} className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-sm flex-shrink-0" style={{ background: color }} />
              <span className="text-xs text-[#888888]">{label}</span>
            </div>
          ))}
          <span className="ml-auto text-xs text-[#888888]">Project Risk Score bands</span>
        </div>
      </div>
    </div>
  );
}
