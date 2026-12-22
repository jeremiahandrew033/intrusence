/** Pure formatting helpers for measured model evaluation values. */
export function formatPercent(value: number | null | undefined): string {
  return value == null || !Number.isFinite(value)
    ? '—'
    : `${(value * 100).toFixed(2)}%`;
}

export function confusionCellOpacity(value: number, rowTotal: number): number {
  if (!Number.isFinite(value) || !Number.isFinite(rowTotal) || rowTotal <= 0 || value <= 0) {
    return 0;
  }
  return Math.min(0.8, 0.8 * value / rowTotal);
}
