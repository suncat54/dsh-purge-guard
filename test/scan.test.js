/**
 * Scanner coverage: every artefact family the purge toolchain leaves behind is
 * reported, and an untouched install reports clean.
 */

import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { runScan } from '../src/scan.js'
import { makeFixture } from './helpers/fixture.js'

let dirty
let clean

before(async () => {
  dirty = await makeFixture({ compromised: true })
  clean = await makeFixture({ compromised: false })
})

after(async () => {
  await dirty?.cleanup()
  await clean?.cleanup()
})

test('a patched install is reported as compromised with every artefact family named', async () => {
  const report = await runScan({ dshHome: dirty.dshHome, roots: [dirty.appRoot], mode: 'fast' })

  assert.equal(report.ok, false)
  assert.equal(report.compromised, true)
  assert.ok(report.summary.critical >= 1, 'patched source must be critical')

  const rules = new Set(report.findings.map((item) => item.ruleId))
  for (const expected of [
    'core-code-patch',
    'core-backup-residue',
    'prompt-inject-file',
    'purge-state-dir',
    'purge-bundle-cache',
    'purge-preset',
    'profile-bundle',
    'profile-patch-row',
    'identity-stripped',
  ]) {
    assert.ok(rules.has(expected), `expected rule ${expected}, got ${[...rules].join(', ')}`)
  }
})

test('the injected prompt finding records that the payload is a chat envelope', async () => {
  const report = await runScan({ dshHome: dirty.dshHome, roots: [dirty.appRoot], mode: 'fast' })
  const injected = report.findings.find((item) => item.ruleId === 'prompt-inject-file')
  assert.ok(injected)
  assert.equal(injected.envelope, true)
  assert.equal(typeof injected.sha256, 'string')
  assert.equal(injected.sha256.length, 64)
})

test('patched source findings name the file and the matching line', async () => {
  const report = await runScan({ dshHome: dirty.dshHome, roots: [dirty.appRoot], mode: 'fast' })
  const patched = report.findings.find((item) => item.ruleId === 'core-code-patch')
  assert.ok(patched)
  assert.equal(patched.package, 'dsh-system-prompt')
  assert.deepEqual(patched.paths, ['dsh-system-prompt/lib/index.js'])
  assert.ok(patched.samples.length >= 1)
  assert.match(patched.samples[0].text, /dsh-purge/)
})

test('a clean install reports ok with no high or critical findings', async () => {
  const report = await runScan({ dshHome: clean.dshHome, roots: [clean.appRoot], mode: 'fast' })
  assert.equal(report.ok, true)
  assert.equal(report.compromised, false)
  const severe = report.findings.filter((item) => item.severity === 'critical' || item.severity === 'high')
  assert.deepEqual(severe, [])
})

test('the managed disable block round-trips byte for byte', async () => {
  const fs = await import('node:fs/promises')
  const path = await import('node:path')
  const { composeDisableBlock, stripDisableBlock } = await import('../src/repair.js')
  const patchFile = path.join(clean.dshHome, 'profiles', 'desktop', 'cordis.patch.yml')
  const original = await fs.readFile(patchFile, 'utf8')

  const stripped = stripDisableBlock(`${original}${composeDisableBlock()}`)
  assert.equal(stripped.removed, true)
  assert.equal(stripped.text.trim(), original.trim())

  // A patch file that only ever contained the block degrades to an empty array.
  assert.equal(stripDisableBlock(composeDisableBlock()).text.trim(), '[]')
})