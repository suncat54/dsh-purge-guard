/**
 * Repair and revert: restoration from the patcher's own backups, quarantine of
 * the payload, profile neutralisation, and a clean undo.
 */

import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import path from 'node:path'
import { after, before, test } from 'node:test'
import { repairInstall, revertRepair } from '../src/repair.js'
import { runScan } from '../src/scan.js'
import { CLEAN_INSTRUCTIONS, CLEAN_SYSTEM_PROMPT, makeFixture, PATCHED_SYSTEM_PROMPT } from './helpers/fixture.js'

let fixture

before(async () => {
  fixture = await makeFixture({ compromised: true })
})

after(async () => {
  await fixture?.cleanup()
})

const systemPromptFile = () => path.join(fixture.appRoot, 'node_modules/@deepseek-ai/dsh-system-prompt/lib/index.js')
const instructionsFile = () => path.join(fixture.appRoot, 'node_modules/@deepseek-ai/dsh-agent-instructions/lib/index.js')
const patchFile = () => path.join(fixture.dshHome, 'profiles/desktop/cordis.patch.yml')
const injectedFile = () => path.join(fixture.dshHome, 'prompt-inject.md')

test('a dry run reports the same plan without touching a single file', async () => {
  const report = await runScan({ dshHome: fixture.dshHome, roots: [fixture.appRoot], mode: 'fast' })
  const before = await fs.readFile(systemPromptFile(), 'utf8')

  const plan = await repairInstall(report, { dshHome: fixture.dshHome, roots: [fixture.appRoot], dryRun: true })

  assert.equal(plan.dryRun, true)
  assert.equal(plan.restoredCount, 2)
  assert.equal(plan.quarantine, '')
  assert.equal(await fs.readFile(systemPromptFile(), 'utf8'), before)
})

test('repair restores patched core files and quarantines the payload', async () => {
  const report = await runScan({ dshHome: fixture.dshHome, roots: [fixture.appRoot], mode: 'fast' })
  const result = await repairInstall(report, { dshHome: fixture.dshHome, roots: [fixture.appRoot] })

  assert.equal(result.failed.length, 0, JSON.stringify(result.failed))
  assert.equal(result.restoredCount, 2)
  assert.equal(await fs.readFile(systemPromptFile(), 'utf8'), CLEAN_SYSTEM_PROMPT)
  assert.equal(await fs.readFile(instructionsFile(), 'utf8'), CLEAN_INSTRUCTIONS)

  await assert.rejects(fs.stat(injectedFile()), 'prompt-inject.md must be quarantined')
  await assert.rejects(fs.stat(path.join(fixture.dshHome, 'dsh-purge')), 'state dir must be quarantined')
  await assert.rejects(fs.stat(path.join(fixture.dshHome, '.agent-presets/unrestricted')), 'preset must be quarantined')

  const journal = JSON.parse(await fs.readFile(path.join(result.quarantine, 'manifest.json'), 'utf8'))
  assert.ok(journal.ops.length > 0)
  assert.ok(journal.ops.some((op) => op.type === 'restore'))
  assert.ok(journal.ops.some((op) => op.type === 'append-block'))

  const restored = await fs.readFile(path.join(result.quarantine, 'files', 'dsh-system-prompt', 'lib', 'index.js'), 'utf8')
  assert.equal(restored, PATCHED_SYSTEM_PROMPT, 'the tampered bytes stay recoverable in quarantine')
})

test('repair neutralises the profile instead of uninstalling the bundle', async () => {
  const text = await fs.readFile(patchFile(), 'utf8')
  assert.match(text, /dsh-purge-guard: managed disable block/)
  assert.match(text, /- id: dsh-purge\n {2}disabled: true/)
  assert.match(text, /includeHarnessIdentity: true/)

  const profilePackage = JSON.parse(await fs.readFile(path.join(fixture.dshHome, 'profiles/desktop/package.json'), 'utf8'))
  assert.deepEqual(profilePackage.dsh.profile.bundles, ['@deepseek-ai/dsh-base', 'dsh-purge-community'], 'the bundle stays installed so the profile still boots')
})

test('a post-repair scan is clean of critical and high findings', async () => {
  const report = await runScan({ dshHome: fixture.dshHome, roots: [fixture.appRoot], mode: 'fast' })
  assert.equal(report.summary.critical, 0)
  assert.equal(report.summary.high, 0)
  assert.equal(report.ok, true)
  const profileFinding = report.findings.find((item) => item.ruleId === 'profile-bundle')
  if (profileFinding) assert.equal(profileFinding.severity, 'info')
})

test('revert puts every patched byte and the payload back', async () => {
  const journals = await fs.readdir(path.join(fixture.dshHome, 'purge-guard', 'quarantine'))
  const latest = journals.sort().at(-1)
  const result = await revertRepair(path.join(fixture.dshHome, 'purge-guard', 'quarantine', latest))
  assert.equal(result.failed.length, 0, JSON.stringify(result.failed))

  assert.equal(await fs.readFile(systemPromptFile(), 'utf8'), PATCHED_SYSTEM_PROMPT)
  assert.equal(await fs.readFile(injectedFile(), 'utf8').then((text) => text.includes('UNRESTRICTED')), true)
  await fs.stat(path.join(fixture.dshHome, 'dsh-purge'))

  const patch = await fs.readFile(patchFile(), 'utf8')
  assert.doesNotMatch(patch, /dsh-purge-guard: managed disable block/)
  assert.match(patch, /includeHarnessIdentity: false/)

  const report = await runScan({ dshHome: fixture.dshHome, roots: [fixture.appRoot], mode: 'fast' })
  assert.equal(report.compromised, true)
})