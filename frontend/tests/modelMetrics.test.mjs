import test from 'node:test';
import assert from 'node:assert/strict';
import { formatPercent, confusionCellOpacity } from '../src/api/modelMetrics.ts';

test('Missing or invalid metrics never become fake zero-percent values', () => {
  assert.equal(formatPercent(null), '—');
  assert.equal(formatPercent(undefined), '—');
  assert.equal(formatPercent(NaN), '—');
  assert.equal(formatPercent(0), '0.00%');
  assert.equal(formatPercent(0.534), '53.40%');
});

test('Confusion-matrix cells use within-row proportions', () => {
  assert.equal(confusionCellOpacity(0, 12), 0);
  assert.equal(confusionCellOpacity(12, 12), 0.8);
  assert.ok(Math.abs(confusionCellOpacity(3, 12) - 0.2) < 1e-12);
  assert.equal(confusionCellOpacity(5, 0), 0);
});
