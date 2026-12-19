export function trafficMessage(failed: boolean, count: number | null, filtered = false) {
  if (failed) return 'Cannot reach the Intrusence backend'
  if (count) return null
  return filtered ? 'No events match your filters.' : 'No data yet. Start the simulation'
}

export function onlyDemo(sources: string[]) {
  return sources.length > 0 && sources.every(source => source === 'demo')
}
