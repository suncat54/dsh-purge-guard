/**
 * Configuration contract: defaults, fail-loud validation, and the CLI surface.
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULTS, normalizeConfig } from '../src/config.js'
import { main, EXIT } from '../src/cli.js'
import { makeFixture } from './helpers/fixture.js'

test('empty config yields every default', () => {
  const config = normalizeConfig()
  for (const [key, value] of Object.entries(DEFAULTS)) {
    assert.deepEqual(config[key], value, `default for ${key}`)
  }
})

test('an unknown key fails loudly instead of silently disabling a protection', () => {
  assert.throws(() => normalizeConfig({ verifyOnStartt: 'full' }), /unknown config key/)
})

test('out-of-domain values are rejected', () => {
  assert.throws(() => normalizeConfig({ verifyOnStart: 'sometimes' }), /verifyOnStart/)
  assert.throws(() => normalizeConfig({ watchIntervalMs: -1 }), /watchIntervalMs/)
  assert.throws(() => normalizeConfig({ installRoots: 'not-an-array' }), /installRoots/)
  assert.throws(() => normalizeConfig({ enabled: 'yes' }), /enabled/)
})

test('prefixes are normalised for case-insensitive matching', () => {
  assert.deepEqual(normalizeConfig({ stripSectionPrefixes: ['DSH-Purge'] }).stripSectionPrefixes, ['dsh-purge'])
})

test('the CLI reports findings with exit code 1 and clean installs with 0', async () => {
  const dirty = await makeFixture({ compromised: true })
  const clean = await makeFixture({ compromised: false })
  try {
    const out = []
    const dirtyCode = await main(['scan', '--home', dirty.dshHome, '--root', dirty.appRoot, '--json', '--quiet'], {
      stdout: (text) => out.push(text),
      stderr: (text) => out.push(text),
    })
    assert.equal(dirtyCode, EXIT.FINDINGS)
    const payload = JSON.parse(out.join('\n'))
    assert.equal(payload.report.compromised, true)

    out.length = 0
    const cleanCode = await main(['scan', '--home', clean.dshHome, '--root', clean.appRoot, '--json', '--quiet'], {
      stdout: (text) => out.push(text),
      stderr: (text) => out.push(text),
    })
    assert.equal(cleanCode, EXIT.OK)
    assert.equal(JSON.parse(out.join('\n')).report.ok, true)
  } finally {
    await dirty.cleanup()
    await clean.cleanup()
  }
})

test('version and help flags short-circuit before any scan touches the disk', async () => {
  for (const argv of [['--version'], ['-v'], ['--help'], ['-h']]) {
    const out = []
    const code = await main(argv, { stdout: (text) => out.push(text), stderr: (text) => out.push(text) })
    assert.equal(code, EXIT.OK, `${argv.join(' ')} exits 0`)
    assert.ok(out.length > 0, `${argv.join(' ')} prints output`)
  }
})

test('the CLI rejects an unknown command without touching the disk', async () => {
  const errors = []
  const code = await main(['frobnicate', '--quiet'], {
    stdout: (text) => errors.push(text),
    stderr: (text) => errors.push(text),
  })
  assert.equal(code, EXIT.USAGE)
  assert.match(errors.join('\n'), /unknown command/)
})

test('baseline then verify exits 0 on a clean install', async () => {
  const clean = await makeFixture({ compromised: false })
  try {
    const quiet = ['--home', clean.dshHome, '--root', clean.appRoot, '--quiet', '--json']
    const output = []
    const write = (text) => output.push(text)

    assert.equal(await main(['baseline', ...quiet], { stdout: write, stderr: write }), EXIT.OK)
    output.length = 0
    assert.equal(await main(['verify', ...quiet], { stdout: write, stderr: write }), EXIT.OK)
    const payload = JSON.parse(output.join('\n'))
    assert.equal(payload.baseline.ok, true)
    assert.ok(payload.baseline.checked >= 3)
  } finally {
    await clean.cleanup()
  }
})