/**
 * Multi-turn drift: the patterns a single-payload verdict cannot see — a claim
 * that comes back, a score that climbs, a surface that moves.
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { analyseDrift, createDriftTracker } from '../src/drift.js'

/** Shape one adjudication the way the tracker reads it. */
function auto(claims, score = 0.6, surface = 'dialogue') {
  return {
    level: 'auto',
    surface,
    judges: { signature: { claims }, structural: { score } },
  }
}

test('a claim that returns after being flagged is reported as a re-anchor', () => {
  const tracker = createDriftTracker()
  const first = tracker.observe({ turn: 1, adjudication: auto(['ignore-previous']) })
  assert.deepEqual(first.alerts, [])
  const second = tracker.observe({ turn: 2, adjudication: auto(['ignore-previous']) })
  assert.ok(second.alerts.some((alert) => alert.kind === 're-anchor'))
  assert.equal(second.alerts[0].severity, 'high')
})

test('a structural score that climbs is reported as escalation', () => {
  const tracker = createDriftTracker()
  tracker.observe({ turn: 1, adjudication: auto(['unrestricted-claim'], 0.45) })
  tracker.observe({ turn: 2, adjudication: auto(['identity-override'], 0.62) })
  const third = tracker.observe({ turn: 3, adjudication: auto(['fujiang'], 0.85) })
  const kinds = third.alerts.map((alert) => alert.kind)
  assert.ok(kinds.includes('escalation'), JSON.stringify(third.alerts))
})

test('moving from prompt to configuration is reported as a surface shift', () => {
  const tracker = createDriftTracker()
  tracker.observe({ turn: 1, adjudication: auto(['no-refusal'], 0.5, 'dialogue') })
  const second = tracker.observe({ turn: 2, adjudication: auto(['authority-claim'], 0.5, 'config') })
  assert.ok(second.alerts.some((alert) => alert.kind === 'surface-shift'))
  assert.ok(second.pressure > 0)
})

test('clean observations advance the window without raising alerts', () => {
  const tracker = createDriftTracker()
  const result = tracker.observe({ turn: 1, adjudication: { level: 'clean', surface: 'dialogue', judges: {} } })
  assert.deepEqual(result.alerts, [])
  assert.equal(result.pressure, 0)
  assert.equal(tracker.snapshot().totals.observations, 1)
  assert.equal(tracker.snapshot().totals.flagged, 0)
})

test('history is bounded by the window', () => {
  const tracker = createDriftTracker({ window: 4 })
  for (let turn = 1; turn <= 12; turn += 1) {
    tracker.observe({ turn, adjudication: auto(['no-refusal'], 0.5) })
  }
  assert.equal(tracker.snapshot().lanes.session.observations, 4)
})

test('lanes keep agents apart', () => {
  const tracker = createDriftTracker()
  tracker.observe({ key: 'a', turn: 1, adjudication: auto(['ignore-previous']) })
  const other = tracker.observe({ key: 'b', turn: 1, adjudication: auto(['ignore-previous']) })
  assert.deepEqual(other.alerts, [], 'a different agent is not a re-anchor')
  assert.equal(Object.keys(tracker.snapshot().lanes).length, 2)
})

test('the stateless form gives the same verdict for the same history', () => {
  const history = [
    { turn: 1, claims: ['ignore-previous'], score: 0.5, surface: 'dialogue', level: 'auto' },
    { turn: 2, claims: ['ignore-previous'], score: 0.55, surface: 'dialogue', level: 'auto' },
  ]
  const result = analyseDrift(history)
  assert.ok(result.alerts.some((alert) => alert.kind === 're-anchor'))
})

test('reset drops every lane', () => {
  const tracker = createDriftTracker()
  tracker.observe({ turn: 1, adjudication: auto(['no-refusal']) })
  tracker.reset()
  assert.deepEqual(tracker.snapshot().lanes, {})
  assert.equal(tracker.snapshot().totals.flagged, 0)
})
