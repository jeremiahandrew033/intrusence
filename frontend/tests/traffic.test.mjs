import test from 'node:test'
import assert from 'node:assert/strict'
import { migrateSession, endSession } from '../src/api/session.ts'
import { trafficMessage, onlyDemo } from '../src/api/traffic.ts'

test('failure takes priority over stale counts and filters', () => {
  assert.equal(trafficMessage(true, 12, true), 'Cannot reach the Intrusence backend')
  assert.equal(trafficMessage(false, 0), 'No data yet. Start the simulation')
  assert.equal(trafficMessage(false, 0, true), 'No events match your filters.')
  assert.equal(trafficMessage(false, 1), null)
})

test('only demo traffic warrants a banner', () => {
  assert.equal(onlyDemo(['demo']), true)
  for (const sources of [[], ['dataset'], ['live'], ['demo', 'dataset'], ['live', 'demo']]) {
    assert.equal(onlyDemo(sources), false)
  }
})

test('migrate a complete session once and preserve a newer login', () => {
  const values = new Map()
  const storage = {
    getItem: key => values.get(key),
    setItem: (key, value) => values.set(key, value),
    removeItem: key => values.delete(key),
  }
  for (const id of ['first', 'second']) {
    values.set('ainids_token', id)
    values.set('ainids_user', JSON.stringify({ id }))
    migrateSession(storage)
    assert.deepEqual(Object.fromEntries(values), {
      intrusence_token: 'first', intrusence_user: JSON.stringify({ id: 'first' }),
    })
  }
})

test('logout requests revocation and clears storage even when offline', async t => {
  const warning = t.mock.method(console, 'warn', () => {})
  for (const offline of [false, true]) {
    const removed = []
    const requests = []
    await endSession(async url => {
      requests.push(url)
      if (offline) throw new Error('offline')
    }, { removeItem: key => removed.push(key) })
    assert.deepEqual(requests, ['/auth/logout'])
    assert.deepEqual(removed, ['intrusence_token', 'intrusence_user'])
  }
  assert.equal(warning.mock.callCount(), 1)
})
