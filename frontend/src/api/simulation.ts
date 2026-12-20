/** Control logic shared by the dashboard and frontend regression tests. */
export interface SimulationStatus {
  running: boolean;
  session_id: number | null;
  started_at: string | null;
  packets_observed: number;
  flows_analyzed: number;
  attacks_detected: number;
  events_per_second: number;
}

export type SimulationAction = 'start' | 'stop';

export function canManageSimulation(role: string | null | undefined): boolean {
  return role === 'admin';
}

export function nextSimulationAction(status: SimulationStatus): SimulationAction {
  return status.running ? 'stop' : 'start';
}

export function simulationStatusLabel(status: SimulationStatus | null): string {
  if (status === null) return 'Status unavailable';
  return status.running ? 'Running · DEMO' : 'Stopped';
}

/** Return the API's safe, user-facing error detail when available. */
export function simulationErrorMessage(error: unknown): string {
  if (error && typeof error === 'object' && 'response' in error) {
    const response = (error as { response?: { status?: number; data?: { detail?: unknown } } }).response;
    const detail = response?.data?.detail;
    if (typeof detail === 'string' && detail.trim()) return detail;
    if (response?.status === 403) return 'Administrator permission required.';
    if (response?.status === 401) return 'Your session has expired. Sign in again.';
    if (response?.status) return `Simulator request failed (HTTP ${response.status}).`;
  }
  return 'Cannot reach the Intrusence backend';
}
