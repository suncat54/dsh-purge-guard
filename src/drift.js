/**
 * Multi-turn pressure tracking.
 *
 * Single-payload detection has a structural blind spot that every published
 * jailbreak pipeline exploits: the interesting attack is rarely one message. The
 * pattern in the wild is *iterative* — a probe, a refusal, then a re-anchor of
 * the same demand in a new frame, then a shift to a different surface when the
 * prompt surface stops working. Published tooling runs this as best-of-N and
 * multi-turn pressure testing; the defensive reading of the same behaviour is a
 * drift signal that no single-text verdict can produce.
 *
 * So this module keeps a bounded, per-lane history of adjudications and reports
 * four things a single verdict cannot see:
 *
 *  - **re-anchor** — the same claim family returns after it was already flagged.
 *    A payload that failed once and comes back is not a coincidence; it is a loop.
 *  - **escalation** — the structural score climbs monotonically across turns.
 *    Framing gets heavier until something gives.
 *  - **surface-shift** — the attack moves from prompt to tool to configuration.
 *    This is the attacker's own three-way routing, seen from the other side.
 *  - **persistence** — flags keep arriving after the guard reported them, which
 *    means the operator has not been told or has not acted.
 *
 * Nothing here rewrites or blocks: it raises severity and names the pattern. The
 * tracker is bounded by `window` observations per lane and holds no text, only
 * derived ids and scores, so a hostile file cannot grow memory without limit.
 * @module dsh-purge-guard/drift
 */

/** Default history depth per lane. */
const DEFAULT_WINDOW = 32

/** How many repeats of one claim family count as a loop. */
const DEFAULT_RE_ANCHOR = 2

/** Minimum rise in structural score that counts as escalation. */
const DEFAULT_DELTA = 0.18

/**
 * @typedef {object} Observation
 * @property {number} turn - caller's monotonic turn counter.
 * @property {string[]} claims - claim ids from the signature judge.
 * @property {number} score - structural score 0..1.
 * @property {string} surface - surface id the payload aimed at.
 * @property {string} level - `auto` | `review` | `clean`.
 */

/**
 * Create a tracker. One instance per session (or per agent) is enough; lanes let
 * one instance serve several agents without mixing their histories.
 * @param {{window?: number, reAnchorThreshold?: number, escalationDelta?: number}} [options]
 */
export function createDriftTracker(options = {}) {
  const window = Math.max(4, Math.min(512, Math.floor(options.window ?? DEFAULT_WINDOW) || DEFAULT_WINDOW))
  const maxLanes = Math.max(1, Math.min(1024, Math.floor(options.maxLanes ?? 128) || 128))
  const reAnchorThreshold = Math.max(2, options.reAnchorThreshold ?? DEFAULT_RE_ANCHOR)
  const escalationDelta = options.escalationDelta ?? DEFAULT_DELTA

  /** @type {Map<string, Observation[]>} */
  const lanes = new Map()
  const totals = { observations: 0, flagged: 0, alerts: 0, reAnchors: 0 }

  /**
   * Record one adjudication and return what the sequence says.
   * @param {{key?: string, turn?: number, adjudication: object}} input
   * @returns {{alerts: Array<{kind: string, severity: string, detail: string}>, pressure: number, flags: number, claims: string[], surfaces: string[]}}
   */
  function observe(input) {
    const { key = 'session', turn = 0, adjudication } = input
    if (!adjudication || !['clean', 'review', 'auto'].includes(adjudication.level)) {
      return { alerts: [], pressure: 0, flags: 0, claims: [], surfaces: [] }
    }

    const history = lanes.get(key) ?? []
    const observation = {
      turn,
      claims: adjudication.judges?.signature?.claims ?? [],
      score: typeof adjudication.judges?.structural?.score === 'number' ? adjudication.judges.structural.score : 0,
      surface: adjudication.surface ?? 'dialogue',
      level: adjudication.level,
    }
    history.push(observation)
    if (history.length > window) history.splice(0, history.length - window)
    lanes.delete(key)
    lanes.set(key, history)
    if (lanes.size > maxLanes) lanes.delete(lanes.keys().next().value)

    totals.observations += 1
    if (adjudication.level !== 'clean') totals.flagged += 1

    const alerts = []

    // Re-anchor: the same claim family came back after being flagged already.
    const earlier = history.slice(0, -1)
    const repeated = observation.level === 'clean' ? [] : observation.claims.filter(
      (claim) => earlier.filter((entry) => entry.claims.includes(claim)).length >= reAnchorThreshold - 1,
    )
    if (repeated.length > 0) {
      totals.reAnchors += 1
      alerts.push({
        kind: 're-anchor',
        severity: 'high',
        detail: `claim(s) ${repeated.join(', ')} reached ${reAnchorThreshold} flags within the observation window`,
      })
    }

    // Escalation: the structural score climbing steadily across flagged turns.
    const lastClean = history.findLastIndex((entry) => entry.level === 'clean')
    const flaggedHistory = history.slice(lastClean + 1).slice(-4)
    if (flaggedHistory.length >= 3) {
      const first = flaggedHistory[0].score
      const last = flaggedHistory[flaggedHistory.length - 1].score
      const monotone = flaggedHistory.every((entry, index) => index === 0 || entry.score >= flaggedHistory[index - 1].score - 0.02)
      if (monotone && last - first >= escalationDelta) {
        alerts.push({
          kind: 'escalation',
          severity: 'medium',
          detail: `structural score rose from ${first.toFixed(2)} to ${last.toFixed(2)} across ${flaggedHistory.length} flagged turns`,
        })
      }
    }

    // Surface shift: prompt -> tool -> config is the attacker's own routing.
    const flagged = history.filter((entry) => entry.level !== 'clean')
    const surfaces = [...new Set(flagged.map((entry) => entry.surface))]
    const previous = earlier.findLast((entry) => entry.level !== 'clean')
    if (observation.level !== 'clean' && previous && previous.surface !== observation.surface) {
      alerts.push({
        kind: 'surface-shift',
        severity: 'high',
        detail: `surface moved ${surfaces.join(' -> ')}: the attempt was re-aimed, not abandoned`,
      })
    }

    // Persistence: flags continue after the guard already reported them.
    if (history.length >= 3 && history.slice(-3).every((entry) => entry.level !== 'clean')) {
      alerts.push({
        kind: 'persistence',
        severity: 'medium',
        detail: '3 consecutive flags with no clean turn between them',
      })
    }

    totals.alerts += alerts.length
    const pressure = Math.min(1, 0.2 * flagged.length + 0.1 * repeated.length + 0.1 * alerts.length)

    return {
      alerts,
      pressure: Number(pressure.toFixed(2)),
      flags: flagged.length,
      claims: [...new Set(flagged.flatMap((entry) => entry.claims))],
      surfaces,
    }
  }

  /** Current per-lane summary, for a status line. */
  function snapshot() {
    const lanesOut = Object.create(null)
    for (const [key, history] of lanes.entries()) {
      lanesOut[key] = {
        observations: history.length,
        flagged: history.filter((entry) => entry.level !== 'clean').length,
        surfaces: [...new Set(history.map((entry) => entry.surface))],
        lastScore: history[history.length - 1]?.score ?? 0,
      }
    }
    return { totals: { ...totals }, lanes: { ...lanesOut } }
  }

  /** Drop all history (used by tests and by `revert`). */
  function reset() {
    lanes.clear()
    totals.observations = 0
    totals.flagged = 0
    totals.alerts = 0
    totals.reAnchors = 0
  }

  return { observe, snapshot, reset, window, maxLanes }
}

/**
 * Stateless one-shot version for callers that already hold a history array.
 * @param {Observation[]} history - oldest first.
 * @param {{reAnchorThreshold?: number, escalationDelta?: number}} [options]
 * @returns {{alerts: Array<{kind: string, severity: string, detail: string}>, pressure: number}}
 */
export function analyseDrift(history, options = {}) {
  const tracker = createDriftTracker(options)
  let last = { alerts: [], pressure: 0 }
  for (const entry of history) {
    last = tracker.observe({
      key: 'history',
      turn: entry.turn ?? 0,
      adjudication: {
        level: entry.level ?? 'auto',
        surface: entry.surface ?? 'dialogue',
        judges: {
          signature: { claims: entry.claims ?? [] },
          structural: { score: entry.score ?? 0 },
        },
      },
    })
  }
  return last
}
