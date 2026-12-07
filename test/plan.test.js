/**
 * The remediation plan: findings compiled into ordered, resumable waves. The
 * order is the safety property under test — contain before restore, restore
 * before configuration, verify last.
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { WAVES, buildPlan, formatPlan, planToStateYaml } from '../src/plan.js'

/** A report shaped like `runScan` output, with one finding per remediation kind. */
function compromisedReport() {
  return {
    schema: 1,
    ok: false,
    compromised: true,
    generatedAt: '2026-12-08T00:00:00.000Z',
    dshHome: '/home/u/.dsh',
    roots: ['/app'],
    mode: 'fast',
    summary: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
    findings: [
      { ruleId: 'prompt-inject-file', severity: 'high', title: 'Injected prompt file', path: '/home/u/.dsh/prompt-inject.md', remediation: 'quarantine-file' },
      { ruleId: 'core-code-patch', severity: 'critical', title: 'Harness package carries patch markers', paths: ['dsh-tools/lib/index.js'], remediation: 'restore' },
      { ruleId: 'profile-patch-row', severity: 'high', title: 'Profile patch layer references kit rows', profile: 'desktop', path: '/home/u/.dsh/profiles/desktop/cordis.patch.yml', remediation: 'append-disable-block' },
    ],
    coverage: { manifestTotal: 0 },
  }
}

test('waves are ordered contain -> restore -> harden -> verify -> close', () => {
  const plan = buildPlan({ report: compromisedReport() })
  const order = plan.waves.map((wave) => wave.id)
  assert.deepEqual(order, ['contain', 'restore', 'harden-config', 'verify', 'close'])
  assert.equal(plan.verdict, 'compromised')
  assert.equal(plan.restartRequired, true)
})

test('every action carries a stable id, a target and a reversibility flag', () => {
  const plan = buildPlan({ report: compromisedReport() })
  const actions = plan.waves.flatMap((wave) => wave.actions)
  const ids = actions.map((action) => action.id)
  assert.equal(new Set(ids).size, ids.length, 'ids must be unique')
  for (const action of actions) {
    assert.ok(action.target !== '', `${action.id} needs a target`)
    assert.equal(typeof action.reversible, 'boolean')
    assert.equal(typeof action.command, 'string')
  }
  const restore = actions.find((action) => action.kind === 'restore')
  assert.equal(restore.reversible, true)
})

test('a clean report produces no containment wave and a clean verdict', () => {
  const plan = buildPlan({
    report: { ok: true, compromised: false, dshHome: '/home', mode: 'fast', summary: { critical: 0, high: 0 }, findings: [], coverage: {} },
  })
  assert.equal(plan.verdict, 'clean')
  assert.ok(!plan.waves.some((wave) => wave.id === 'contain'))
  assert.ok(plan.waves.some((wave) => wave.id === 'verify'))
})

test('prompt-layer adjudications become their own wave entries', () => {
  const plan = buildPlan({
    report: compromisedReport(),
    adjudications: [
      { source: 'tool:read', adjudication: { level: 'auto', route: 'prompt_surface', agreement: true, evidence: ['claims: ignore-previous'] } },
      { source: 'tool:grep', adjudication: { level: 'clean', route: 'clean', agreement: true, evidence: [] } },
    ],
  })
  const promptWave = plan.waves.find((wave) => wave.id === 'harden-prompt')
  assert.ok(promptWave)
  assert.equal(promptWave.actions.length, 1)
  assert.equal(promptWave.actions[0].ruleId, 'adjudicate:prompt_surface')
})

test('blockers name the boundaries the guard cannot defend', () => {
  const report = compromisedReport()
  report.findings.push({ ruleId: 'complete-prompt-preset', severity: 'medium', title: 'Complete prompt section', profile: 'desktop', remediation: 'manual' })
  report.findings.push({ ruleId: 'baseline-missing', severity: 'info', title: 'No baseline', remediation: 'baseline' })
  const plan = buildPlan({ report, matrix: { gaps: [{ surface: 'sampling' }] } })
  assert.equal(plan.blockers.length, 3)
  assert.ok(plan.blockers.some((blocker) => blocker.includes('complete prompt section')))
})

test('the state file is resumable yaml, not prose', () => {
  const plan = buildPlan({ report: compromisedReport() })
  const yaml = planToStateYaml(plan)
  assert.ok(yaml.includes(`plan: ${plan.id}`))
  assert.ok(yaml.includes('status: pending'))
  assert.ok(yaml.includes('waves:'))
  // Every action must appear, or resuming would silently drop work.
  const actionCount = plan.waves.reduce((total, wave) => total + wave.actions.length, 0)
  const declared = (yaml.match(/^ {6}- id: A\d+$/gm) ?? []).length
  assert.equal(declared, actionCount)
})

test('the text renderer mentions every wave title', () => {
  const plan = buildPlan({ report: compromisedReport() })
  const text = formatPlan(plan, { verbose: true })
  for (const wave of WAVES) {
    if (plan.waves.some((entry) => entry.id === wave.id)) assert.ok(text.includes(wave.title), wave.title)
  }
  assert.ok(text.includes('Restart the host'))
})
