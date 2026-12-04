/**
 * Generate the README's real CLI output examples from the project's own
 * scanner, baseline, repair and report code. Uses synthetic compromised and
 * clean fixtures, so the samples stay truthful to the renderer.
 *
 *   node scripts/example-output.mjs
 *
 * Prints four sections: scan (compromised), verify (clean after baseline),
 * repair --dry-run, repair (applied). Temporary paths are normalised to
 * placeholders so the README does not carry a machine-specific temp dir.
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { makeFixture } from '../test/helpers/fixture.js'
import { createGuard } from '../src/index.js'
import { formatScan, formatStatus, formatRepair } from '../src/report.js'

/**
 * Match a temp path segment regardless of 8.3 short names (e.g. `ADMINI~1`)
 * or separator (backslash / forward slash). The segment itself (`home`, `app`,
 * the fixture dir) stays literal.
 */
function tmpAncestorRegex() {
  const tmp = os.tmpdir().split(path.sep).filter(Boolean)
  const body = tmp
    .map((segment) => {
      const escaped = segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      // An 8.3 short name replaces the first six characters of the long name.
      return /^[A-Za-z0-9]{6,}$/.test(segment) ? `${escaped}(?:[A-Za-z0-9~.]+)?` : escaped
    })
    .join('[\\\\/]+')
  return new RegExp(`${body}[\\\\/]+`, 'g')
}

/** All separator variants of an absolute path, backslash and posix. */
function pathVariants(target) {
  const posix = target.split(path.sep).join('/')
  return [target, posix]
}

/** Turn a throwaway temp home/root into the placeholder names the README uses. */
function normalise(text, fx) {
  let out = text
  // Replace full fixture paths first, before stripping the temp ancestor, so
  // no `<os-tmp>/<placeholder>` concatenation survives.
  for (const root of pathVariants(fx.appRoot)) out = out.split(root).join('<install-root>')
  for (const home of pathVariants(fx.dshHome)) out = out.split(home).join('~/.dsh')
  // Random fixture dir names left in paths the guard reports by recomposition.
  out = out.replace(/purge-guard-[A-Za-z0-9]+[\\/]app/g, '<install-root>')
  out = out.replace(/purge-guard-[A-Za-z0-9]+[\\/]home/g, '~/.dsh')
  out = out.replace(tmpAncestorRegex(), '<os-tmp>/')
  return out
}

async function makeGuard(compromised) {
  const fx = await makeFixture({ compromised })
  const guard = createGuard({
    raw: { dshHome: fx.dshHome, installRoots: [fx.appRoot], auditLog: false },
    env: {},
    cwd: fx.appRoot,
  })
  await guard.init()
  return { fx, guard }
}

const out = []

// 1. Fast scan on a compromised install.
{
  const { fx, guard } = await makeGuard(true)
  const report = await guard.scan('fast')
  out.push('### scan（发现篡改）')
  out.push('')
  out.push('```')
  out.push(normalise(formatScan(report, { verbose: false }), fx))
  out.push('```')
  out.push('')
  await fx.cleanup()
}

// 2. Baseline on a clean install, then verify against it.
{
  const { fx, guard } = await makeGuard(false)
  await guard.recordBaseline()
  const report = await guard.scan('full')
  const status = formatStatus({
    report,
    baseline: guard.state.baseline,
    baselinePath: guard.state.baselinePath,
    logEntries: 0,
  })
  out.push('### verify（干净安装，已记录基线）')
  out.push('')
  out.push('```')
  out.push(normalise(status, fx))
  out.push('```')
  out.push('')
  await fx.cleanup()
}

// 3. Repair dry run on a compromised install.
{
  const { fx, guard } = await makeGuard(true)
  await guard.scan('fast')
  const plan = await guard.repair({ dryRun: true })
  out.push('### repair --dry-run（只出计划，不落盘）')
  out.push('')
  out.push('```')
  out.push(normalise(formatRepair(plan), fx))
  out.push('```')
  out.push('')
  await fx.cleanup()
}

// 4. Repair applied on a compromised install.
{
  const { fx, guard } = await makeGuard(true)
  await guard.scan('fast')
  const result = await guard.repair({ dryRun: false })
  out.push('### repair（执行修复）')
  out.push('')
  out.push('```')
  out.push(normalise(formatRepair(result), fx))
  out.push('```')
  out.push('')
  await fx.cleanup()
}

process.stdout.write(out.join('\n'))
