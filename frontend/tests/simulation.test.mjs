import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canManageSimulation,
  nextSimulationAction,
  simulationStatusLabel,
  simulationErrorMessage,
} from '../src/api/simulation.ts';

const stopped = {
  running: false, session_id: null, started_at: null,
  packets_observed: 0, flows_analyzed: 0, attacks_detected: 0, events_per_second: 0,
};

test('only administrators can control simulation', () => {
  assert.equal(canManageSimulation('admin'), true);
  for (const role of ['analyst', 'viewer', undefined, null]) {
    assert.equal(canManageSimulation(role), false);
  }
});

test('start and stop follow actual server status, not guessed activity', () => {
  assert.equal(nextSimulationAction(stopped), 'start');
  assert.equal(nextSimulationAction({ ...stopped, running: true, events_per_second: 3 }), 'stop');
  assert.equal(simulationStatusLabel(stopped), 'Stopped');
  assert.equal(simulationStatusLabel({ ...stopped, running: true }), 'Running · DEMO');
  assert.equal(simulationStatusLabel(null), 'Status unavailable');
});

test('simulation errors preserve backend details and explain network failure', () => {
  assert.equal(simulationErrorMessage({ response: { status: 503, data: { detail: 'Models unavailable' } } }), 'Models unavailable');
  assert.equal(simulationErrorMessage({ response: { status: 403 } }), 'Administrator permission required.');
  assert.equal(simulationErrorMessage({ response: { status: 401 } }), 'Your session has expired. Sign in again.');
  assert.equal(simulationErrorMessage(new Error('Network Error')), 'Cannot reach the Intrusence backend');
});
