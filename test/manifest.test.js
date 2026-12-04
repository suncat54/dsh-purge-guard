/**
 * Baseline manifests: record, detect a marker-free edit, and prove that the
 * marker scan alone cannot see it.
 */

import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import path from 'node:path'
import { after, before, test } from 'node:test'
import { buildBaseline, readBaseline, verifyBaseline, writeBaseline } from '../src/manifest.js'
import { runScan } from '../src/scan.js'
import { COERCED_INSTRUCTIONS, makeFixture } from './helpers/fixture.js'

let fixture
let baselinePath

before(async () => {
  fixture = await makeFixture({ compromised: false })
  baselinePath = path.join(fixture.root, 'baseline.json')
})

after(async () => {
  await fixture?.cleanup()
})

test('a baseline covers the patchable surface and skips locale data', async () => {
  const baseline = await buildBaseline({ roots: [fixture.appRoot] })
  assert.equal(baseline.schema, 1)
  assert.equal(baseline.harnessVersion, '0.2.2-rc.5')
  assert.ok(Object.keys(baseline.entries).includes('dsh-system-prompt/lib/index.js'))
  assert.ok(Object.keys(baseline.entries).includes('dsh-tool-todo/package.json'))
  assert.ok(baseline.coverage.packages >= 3)

  await writeBaseline(baselinePath, baseline)
  const reread = await readBaseline(baselinePath)
  assert.deepEqual(reread.entries, baseline.entries)
})

test('the clean install verifies against its own baseline', async () => {
  const baseline = await readBaseline(baselinePath)
  const diff = await verifyBaseline(baseline, { roots: [fixture.appRoot], includeAdded: true })
  assert.equal(diff.ok, true)
  assert.equal(diff.modified.length, 0)
  assert.equal(diff.added.length, 0)
})

test('a marker-free edit is invisible to the fast scan but not to the baseline', async () => {
  const file = path.join(fixture.appRoot, 'node_modules/@deepseek-ai/dsh-agent-instructions/lib/index.js')
  await fs.writeFile(file, COERCED_INSTRUCTIONS, 'utf8')

  const fast = await runScan({ dshHome: fixture.dshHome, roots: [fixture.appRoot], mode: 'fast' })
  assert.equal(fast.ok, true, 'the coerced constant carries no marker, so a marker scan cannot see it')

  const baseline = await readBaseline(baselinePath)
  const full = await runScan({ dshHome: fixture.dshHome, roots: [fixture.appRoot], mode: 'full', baseline })
  assert.equal(full.ok, false)
  const drift = full.findings.find((item) => item.ruleId === 'core-manifest-drift')
  assert.ok(drift)
  assert.deepEqual(drift.paths, ['dsh-agent-instructions/lib/index.js'])
  assert.equal(drift.severity, 'critical')
})

test('full mode without a baseline says so instead of claiming clean', async () => {
  const full = await runScan({ dshHome: fixture.dshHome, roots: [fixture.appRoot], mode: 'full', baseline: null })
  const missing = full.findings.find((item) => item.ruleId === 'baseline-missing')
  assert.ok(missing)
  assert.equal(missing.severity, 'info')
})