import { useState, useEffect } from 'react';
import axios from 'axios';
import { confusionCellOpacity, formatPercent } from '../api/modelMetrics';
import { Settings, Shield, Database, Cpu, Server, CheckCircle, XCircle, Info } from 'lucide-react';
import client from '../api/client';
import { PageHeader, Spinner } from '../components/shared';
import { useAuth } from '../context/AuthContext';

interface HealthData {
  db_dialect: string;
  db_filename: string | null;
  models_loaded: boolean;
  risk_weights: Record<string, number>;
  version: string;
}

interface ClassMetrics {
  precision: number;
  recall: number;
  f1: number;
  support: number;
}

interface EvaluationReport {
  dataset_label: 'synthetic' | 'cicids2017' | 'unverified';
  provenance_warning: string;
  test_samples?: number;
  stage1?: { precision_anomaly?: number; recall_anomaly?: number; f1_anomaly?: number; benign_false_positive_rate?: number | null };
  pipeline: {
    accuracy?: number;
    macro_f1?: number;
    benign_false_positive_rate?: number | null;
    labels?: string[];
    confusion_matrix?: number[][];
    per_class?: Record<string, ClassMetrics>;
    samples?: number;
  };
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

export default function SettingsPage() {
  const { user } = useAuth();
  const [health, setHealth] = useState<HealthData | null>(null);
  const [checking, setChecking] = useState(true);
  const [evaluation, setEvaluation] = useState<EvaluationReport | null>(null);
  const [evaluationLoading, setEvaluationLoading] = useState(true);
  const [evaluationError, setEvaluationError] = useState<string | null>(null);
  const modelsLoaded = health?.models_loaded ?? null;

  const checkHealth = async () => {
    setChecking(true);
    try {
      const res = await client.get<HealthData>('/system/info');
      setHealth(res.data);
    } catch {
      setHealth(null);

    } finally {
      setChecking(false);
    }
  };

  const loadEvaluation = async () => {
    setEvaluationLoading(true);
    try {
      const response = await client.get<EvaluationReport>('/ml/metrics');
      setEvaluation(response.data);
      setEvaluationError(null);
    } catch (error) {
      setEvaluation(null);
      const code = axios.isAxiosError(error) ? error.response?.status : undefined;
      setEvaluationError(code === 404
        ? 'No evaluation metrics yet. Train the models to generate models/metrics.json.'
        : 'Unable to load model evaluation metrics from the backend.');
    } finally {
      setEvaluationLoading(false);
    }
  };

  const refresh = () => { void checkHealth(); void loadEvaluation(); };
  useEffect(() => { refresh(); }, []);

  return (
    <div className="p-8 pb-20 max-w-4xl mx-auto page-enter">
      <PageHeader title="Settings" subtitle="System configuration · model info · dataset reference" />

      {!checking && !health && <p role="alert">Cannot reach the Intrusence backend</p>}
      {/* System Status */}
      <section className="glass-panel p-6 mb-5">
        <div className="flex items-center justify-between mb-5">
          <div className="flex items-center gap-2">
            <Server size={16} className="text-[#E50914]" />
            <h3 className="text-base font-semibold text-[#F5F5F5]">System Health</h3>
          </div>
          <button onClick={refresh} disabled={checking || evaluationLoading} className="btn btn-ghost btn-sm">
            {checking ? <Spinner size={13} /> : 'Check'}
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            {
              label: 'Backend API',
              value: checking ? 'Checking…' : health ? 'Online' : 'Unavailable',
              icon: health ? <CheckCircle size={16} className="text-[#FF3131]" /> : <XCircle size={16} className="text-[#E50914]" />,
              sub: health ? `v${health.version}` : 'Not reachable',
            },
            { label: 'Database', value: health?.db_dialect ?? 'Unknown', icon: <Database size={16} className="text-[#FF6B00]" />, sub: health?.db_filename },
            { label: 'Stage 1 Model', value: modelsLoaded === null ? 'Unknown' : modelsLoaded ? 'Loaded' : 'Unavailable', icon: <Cpu size={16} className="text-[#E50914]" />, sub: 'Isolation Forest' },
            { label: 'Stage 2 Model', value: modelsLoaded === null ? 'Unknown' : modelsLoaded ? 'Loaded' : 'Unavailable', icon: <Cpu size={16} className="text-[#FF3131]" />, sub: 'Random Forest / Centroid' },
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
            { label: 'Auth Method', value: 'JWT Bearer Token' },
          ].map(({ label, value }) => (
            <div key={label}>
              <p className="text-[10px] text-[#888888] uppercase tracking-wider mb-1">{label}</p>
              <p className="text-sm font-mono text-[#F5F5F5]">{value}</p>
            </div>
          ))}
        </div>
        <div className="mt-4 p-3 rounded-lg text-xs text-[#888888] bg-[#181818] border border-[#262626]">
          <Info size={12} className="inline mr-1.5 text-[#E50914]" />
          Token expires per the server's ACCESS_TOKEN_EXPIRE_MINUTES setting. Rate-limited to 5 login attempts per 60 seconds.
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

              </tr>
            </thead>
            <tbody>
              {Object.entries(health?.risk_weights ?? {}).map(([key, weight]) => (
                <tr key={key}>
                  <td className="font-semibold text-[#F5F5F5]">{key.replace(/_/g, ' ')}</td>
                  <td><span className="badge badge-new">{weight.toLocaleString('en-US', { style: 'percent', maximumFractionDigits: 3 })}</span></td>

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

      {/* Model evaluation: all values are fetched from the authenticated API. */}
      <section className="glass-panel p-6 mb-5" aria-label="Model Performance">
        <div className="flex flex-wrap justify-between items-center gap-3 mb-4">
          <div>
            <h3 className="text-base font-semibold text-[#F5F5F5]">Model Performance</h3>
            <p className="text-xs text-[#888888] mt-1">Measured on the recorded holdout dataset, not live SOC traffic</p>
          </div>
          {evaluation && (
            <span className={`badge ${evaluation.dataset_label === 'synthetic' ? 'badge-demo' : 'badge-dataset'}`}>
              {evaluation.dataset_label === 'synthetic'
                ? 'SYNTHETIC EVALUATION'
                : evaluation.dataset_label === 'cicids2017' ? 'CIC-IDS2017 EVALUATION' : 'UNVERIFIED DATASET'}
            </span>
          )}
        </div>
        {evaluationLoading && <div className="flex items-center gap-2 text-sm text-[#888888]"><Spinner size={16} /> Loading verified metrics…</div>}
        {!evaluationLoading && evaluationError && <p role="alert" className="text-sm text-[#FF6B00]">{evaluationError}</p>}
        {evaluation && !evaluationLoading && (
          <>
            <div role="status" className={`rounded-lg border p-4 mb-5 text-sm ${evaluation.dataset_label === 'synthetic' || evaluation.dataset_label === 'unverified'
              ? 'border-[#FF6B00] text-[#FFB000] bg-[#21150C]'
              : 'border-[#262626] text-[#BBBBBB] bg-[#111111]'}`}>
              <strong>{evaluation.dataset_label === 'synthetic' ? 'Synthetic-data warning: ' : 'Evaluation limitation: '}</strong>
              {evaluation.provenance_warning}
            </div>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-3 mb-5">
              {[
                { label: 'Stage 1 Precision', value: evaluation.stage1?.precision_anomaly },
                { label: 'Stage 1 Recall', value: evaluation.stage1?.recall_anomaly },
                { label: 'Stage 1 F1', value: evaluation.stage1?.f1_anomaly },
                { label: 'Stage 2 Accuracy', value: evaluation.pipeline.accuracy },
                { label: 'Stage 2 Macro F1', value: evaluation.pipeline.macro_f1 },
                { label: 'Benign False-Positive Rate', value: evaluation.pipeline.benign_false_positive_rate },
              ].map(item => (
                <div key={item.label} className="rounded-xl bg-[#141414] border border-[#262626] p-4">
                  <div className="text-xs text-[#888888]">{item.label}</div>
                  <div className="text-lg font-mono font-semibold text-[#F5F5F5] mt-1">{formatPercent(item.value)}</div>
                  <div className="text-[10px] text-[#888888] mt-1">{evaluation.dataset_label.toUpperCase()}</div>
                </div>
              ))}
            </div>
            {evaluation.pipeline.per_class && (
              <div className="overflow-x-auto mb-5">
                <h4 className="text-sm font-semibold text-[#F5F5F5] mb-3">Per-class holdout results</h4>
                <table className="data-table">
                  <thead><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr></thead>
                  <tbody>
                    {Object.entries(evaluation.pipeline.per_class).map(([name, values]) => (
                      <tr key={name}>
                        <td className="text-xs">{name}</td>
                        <td>{formatPercent(values.precision)}</td>
                        <td>{formatPercent(values.recall)}</td>
                        <td>{formatPercent(values.f1)}</td>
                        <td className="font-mono">{values.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {evaluation.pipeline.labels && evaluation.pipeline.confusion_matrix && (
              <div className="overflow-x-auto">
                <h4 className="text-sm font-semibold text-[#F5F5F5] mb-3">Holdout confusion matrix</h4>
                <p className="text-xs text-[#888888] mb-3">Rows: actual class · Columns: predicted class · Darker red: larger within-row share</p>
                <table className="data-table">
                  <thead><tr><th>Actual / Predicted</th>{evaluation.pipeline.labels.map(label => (
                    <th key={label} className="text-[10px] whitespace-nowrap">{label}</th>
                  ))}</tr></thead>
                  <tbody>
                    {evaluation.pipeline.confusion_matrix.map((row, i) => {
                      const rowTotal = row.reduce((sum, n) => sum + n, 0);
                      return (
                        <tr key={evaluation.pipeline.labels?.[i] ?? i}>
                          <td className="text-xs whitespace-nowrap">{evaluation.pipeline.labels?.[i]}</td>
                          {row.map((count, j) => (
                            <td key={j} className="font-mono text-xs text-center"
                              title={`${evaluation.pipeline.labels?.[i]} → ${evaluation.pipeline.labels?.[j]}: ${count}`}
                              style={{ backgroundColor: `rgba(229,9,20,${confusionCellOpacity(count, rowTotal)})` }}>
                              {count}
                            </td>
                          ))}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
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
