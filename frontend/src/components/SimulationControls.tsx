import { useCallback, useEffect, useState } from 'react';
import { Play, RefreshCw, Square } from 'lucide-react';
import client from '../api/client';
import { useAuth } from '../context/AuthContext';
import { Spinner } from './shared';
import {
  canManageSimulation, nextSimulationAction, simulationErrorMessage,
  simulationStatusLabel,
  type SimulationStatus,
} from '../api/simulation';

interface SimulationControlsProps {
  onUpdate: () => void | Promise<void>;
}

/** Admin-only controls for the existing backend replay endpoints. */
export default function SimulationControls({ onUpdate }: SimulationControlsProps) {
  const { user } = useAuth();
  const [status, setStatus] = useState<SimulationStatus | null>(null);
  const [checking, setChecking] = useState(true);
  const [busy, setBusy] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refreshStatus = useCallback(async () => {
    try {
      const response = await client.get<SimulationStatus>('/ml/simulate/status');
      setStatus(response.data);
      setStatusError(null);
    } catch (error) {
      setStatus(null);
      setStatusError(simulationErrorMessage(error));
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    void refreshStatus();
    const timer = setInterval(() => { void refreshStatus(); }, 10000);
    return () => clearInterval(timer);
  }, [refreshStatus]);

  const controlSimulation = async () => {
    if (!canManageSimulation(user?.role) || !status || busy) return;
    const action = nextSimulationAction(status);
    setBusy(true);
    setActionError(null);
    setNotice(null);
    try {
      const response = await client.post<{ success: boolean; message: string }>(
        `/ml/simulate/${action}`,
        action === 'start' ? { events_per_second: 3 } : undefined,
      );
      if (!response.data.success) {
        setActionError(response.data.message || 'The simulation state could not be changed.');
      } else {
        setNotice(action === 'start'
          ? 'Synthetic demo traffic started. Dashboard statistics will update as flows are processed.'
          : 'Simulation stopped. Existing demo events remain in the database.');
      }
    } catch (error) {
      setActionError(simulationErrorMessage(error));
    } finally {
      await refreshStatus();
      await onUpdate();
      setBusy(false);
    }
  };

  const isAdmin = canManageSimulation(user?.role);
  return (
    <section className="glass-panel p-5 mb-5" aria-label="Traffic simulation controls">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-3 mb-1.5">
            <h3 className="text-sm font-semibold text-[#F5F5F5]">Traffic Simulator</h3>
            <span className={`badge ${status?.running ? 'badge-demo' : 'badge-low'}`}>
              {checking && !status ? 'Checking…' : simulationStatusLabel(status)}
            </span>
          </div>
          <p className="text-xs text-[#888888]">
            Replays synthetic network flows through the ML models. This is not live traffic.
          </p>
          {status?.running && (
            <p className="text-xs font-mono text-[#FFB000] mt-2">
              Session #{status.session_id} · {status.events_per_second} flows/sec configured · {status.flows_analyzed.toLocaleString()} analyzed
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => void refreshStatus()}
            disabled={busy || checking} aria-label="Refresh simulator status">
            <RefreshCw size={14} /> Refresh status
          </button>
          {isAdmin ? (
            <button type="button" className={`btn ${status?.running ? 'btn-danger' : 'btn-primary'}`}
              onClick={() => void controlSimulation()} disabled={!status || busy}>
              {busy ? <Spinner size={14} /> : status?.running ? <Square size={14} /> : <Play size={14} />}
              {busy ? 'Updating…' : status?.running ? 'Stop Simulation' : 'Start Simulation'}
            </button>
          ) : (
            <span className="text-xs text-[#888888]">Administrator permission required to control simulation.</span>
          )}
        </div>
      </div>
      {statusError && <p role="alert" className="text-xs text-[#FF6B00] mt-3">{statusError}</p>}
      {actionError && <p role="alert" className="text-xs text-[#FF6B00] mt-3">{actionError}</p>}
      {notice && <p role="status" className="text-xs text-[#F5F5F5] mt-3">{notice}</p>}
    </section>
  );
}
