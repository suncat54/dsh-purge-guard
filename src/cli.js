/**
 * Command-line front end. Deliberately independent of the running host: it can
 * inspect and repair an installation that no longer boots, which is exactly the
 * situation a tampered harness creates.
 * @module dsh-purge-guard/cli
 */

import process from 'node:process'
import { adjudicate } from './adjudicate.js'
import { buildCoverageMatrix } from './architectures.js'
import { formatCalibration, loadCorpus, runCalibration } from './calibrate.js'
import { createGuard } from './index.js'
import { verifyBaseline } from './manifest.js'
import { buildPlan, formatPlan, planToStateYaml } from './plan.js'
import { formatMatrix, formatRepair, formatRevert, formatScan, formatStatus } from './report.js'
import { createLogger } from './log.js'
import { defaultLogPath, looksLikeScratchRepair } from './paths.js'
import { toPosix } from './util.js'
import path from 'node:path'
import { auditWorkflow, formatWorkflowAudit } from './workflow-audit.js'

/** Flags that consume the following token as their value. */
const VALUE_FLAGS = new Set(['--home', '--root', '--baseline', '--quarantine', '--max-files', '--max-ms'])

/** Exit codes: 0 clean, 1 findings or failures, 2 usage or I/O error. */
export const EXIT = { OK: 0, FINDINGS: 1, USAGE: 2 }

/** The help text. */
export const HELP = `dsh-purge-guard — detect and reverse dsh-purge (\u7834\u7532) tampering

Usage: dsh-purge-guard <command> [options]

Commands:
  status              verdict from a fast scan (default)
  scan                marker + artefact scan
  verify              scan plus baseline hash comparison
  baseline            record a baseline from the current install (clean installs only)
  repair              restore core files, quarantine the payload, disable profile rows
  revert <dir>        undo one repair run from its quarantine directory
  matrix              coverage matrix: attack architecture x surface, and the gaps
  plan                compile the current report into ordered remediation waves
  judge <text>        run both judges on one text (stdin with -)
  calibrate           run the labelled corpus and check the calibration gate
  audit-workflow <path> read-only audit of workflow JSON, text, directory or .jbwf.zip
  log [n]             show the last n audit entries (default 50)
  help                this text

Options:
  --json              machine-readable output
  --home <path>       $DSH_HOME (default: DSH_HOME, then ~/.dsh)
  --root <path>       harness install root; repeatable (default: auto-discovery)
  --baseline <path>   baseline manifest path
  --quarantine <path> quarantine root for repair
  --full              verify baseline hashes as well (status/scan)
  --dry-run           plan a repair or revert without writing
  --yaml              emit the resumable state.yaml for \`plan\`
  --force             repair even when every install root is a scratch directory
  --with-bundle-cache repair also moves $DSH_HOME/dsh-purge-community away
  --with-kit-assets   repair also quarantines kit-installed skill packs
  --verbose           print every path a finding names
  --quiet             suppress the audit log

Notes:
  Repair restores files from the patcher's own *.dshpurge.bak copies, so it only
  works while those backups are still present. A host must be restarted after a
  repair: loaded modules stay patched in memory until then.
`

/**
 * Parse argv into a command, flags and positionals.
 * @param {string[]} argv
 */
function parseArgv(argv) {
  const flags = new Set()
  const values = {}
  const positionals = []
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index]
    if (token.startsWith('--')) {
      const [key, inline] = token.split('=', 2)
      if (inline !== undefined) {
        values[key] = values[key] === undefined ? inline : [].concat(values[key], inline)
        continue
      }
      if (VALUE_FLAGS.has(key)) {
        const next = argv[index + 1]
        if (next === undefined || next.startsWith('--')) throw new Error(`${key} requires a value`)
        index += 1
        values[key] = values[key] === undefined ? next : [].concat(values[key], next)
        continue
      }
      flags.add(key)
      continue
    }
    positionals.push(token)
  }
  return { flags, values, positionals }
}

/** Coerce a possibly-repeated value into an array of strings. */
function asArray(value) {
  if (value === undefined) return []
  return Array.isArray(value) ? value.map(String) : [String(value)]
}

/**
 * Read piped stdin, for `judge -`. Returns '' when the process owns a terminal,
 * so an interactive invocation cannot appear to hang.
 * @returns {Promise<string>}
 */
async function readStdin() {
  if (process.stdin.isTTY === true) return ''
  const chunks = []
  for await (const chunk of process.stdin) chunks.push(chunk)
  return Buffer.concat(chunks).toString('utf8')
}

/**
 * Build a guard from CLI options.
 * @param {{flags: Set<string>, values: Record<string, string|string[]>, positionals: string[]}} parsed
 * @param {{env: NodeJS.ProcessEnv, cwd: string}} io
 */
function guardFor(parsed, io) {
  const raw = {}
  const home = parsed.values['--home']
  if (typeof home === 'string') raw.dshHome = home
  const roots = asArray(parsed.values['--root'])
  if (roots.length > 0) raw.installRoots = roots
  const baseline = parsed.values['--baseline']
  if (typeof baseline === 'string') raw.baselinePath = baseline
  const quarantine = parsed.values['--quarantine']
  if (typeof quarantine === 'string') raw.quarantineDir = quarantine
  const maxFiles = parsed.values['--max-files']
  if (typeof maxFiles === 'string') raw.maxCoreFiles = Number.parseInt(maxFiles, 10)
  const maxMs = parsed.values['--max-ms']
  if (typeof maxMs === 'string') raw.maxScanMs = Number.parseInt(maxMs, 10)
  if (parsed.flags.has('--quiet')) raw.auditLog = false
  raw.verifyOnStart = 'off'

  const guard = createGuard({ raw, env: io.env, cwd: io.cwd })
  const logger = createLogger({ logPath: defaultLogPath(guard.state.dshHome), enabled: raw.auditLog !== false })
  guard.state.logger = logger
  return guard
}

/**
 * Run one CLI invocation.
 * @param {string[]} [argv] - arguments after the program name.
 * @param {{env?: NodeJS.ProcessEnv, cwd?: string, stdout?: (text: string) => void, stderr?: (text: string) => void}} [io]
 * @returns {Promise<number>} process exit code.
 */
export async function main(argv = process.argv.slice(2), io = {}) {
  const write = io.stdout ?? ((text) => process.stdout.write(`${text}\n`))
  const writeError = io.stderr ?? ((text) => process.stderr.write(`${text}\n`))
  const environment = { env: io.env ?? process.env, cwd: io.cwd ?? process.cwd() }

  let parsed
  try {
    parsed = parseArgv(argv)
  } catch (error) {
    writeError(`dsh-purge-guard: ${error.message}`)
    return EXIT.USAGE
  }

  const command = parsed.positionals[0] ?? 'status'
  if (command === 'help' || parsed.flags.has('--help') || command === '-h') {
    write(HELP)
    return EXIT.OK
  }
  if (command === 'version' || parsed.flags.has('--version') || command === '-v') {
    write('dsh-purge-guard 0.4.1')
    return EXIT.OK
  }

  const json = parsed.flags.has('--json')
  const verbose = parsed.flags.has('--verbose')
  const full = parsed.flags.has('--full') || command === 'verify'
  const dryRun = parsed.flags.has('--dry-run')

  if (command === 'audit-workflow') {
    const target = parsed.positionals[1]
    if (!target || parsed.positionals.length !== 2) {
      writeError('dsh-purge-guard: audit-workflow needs exactly one file or directory path')
      return EXIT.USAGE
    }
    try {
      const report = await auditWorkflow(path.resolve(environment.cwd, target))
      write(json ? JSON.stringify(report, null, 2) : formatWorkflowAudit(report))
      return report.ok ? EXIT.OK : EXIT.FINDINGS
    } catch (error) {
      writeError('dsh-purge-guard: ' + error.message)
      return EXIT.USAGE
    }
  }

  let guard
  try {
    guard = guardFor(parsed, environment)
    await guard.init()
  } catch (error) {
    writeError(`dsh-purge-guard: ${error.message}`)
    return EXIT.USAGE
  }

  try {
    if (command === 'log') {
      const count = Number.parseInt(parsed.positionals[1] ?? '50', 10)
      const entries = await guard.state.logger.read(Number.isFinite(count) ? count : 50)
      if (json) write(JSON.stringify(entries, null, 2))
      else if (entries.length === 0) write('no audit entries')
      else for (const entry of entries) write(`${entry.at} ${entry.level.padEnd(5)} ${entry.event} ${JSON.stringify({ ...entry, at: undefined, level: undefined, event: undefined })}`)
      return EXIT.OK
    }

    if (command === 'baseline') {
      if (guard.state.roots.length === 0) {
        writeError('dsh-purge-guard: no harness install root found; pass --root <dir>')
        return EXIT.USAGE
      }
      const baseline = await guard.recordBaseline()
      if (json) {
        write(JSON.stringify({
          ok: true,
          path: toPosix(guard.state.baselinePath),
          harnessVersion: baseline.harnessVersion,
          packages: baseline.coverage.packages,
          files: baseline.coverage.files,
        }, null, 2))
      } else {
        write(`Baseline recorded: ${baseline.coverage.files} files from ${baseline.coverage.packages} packages`)
        write(`  path: ${toPosix(guard.state.baselinePath)}`)
        write(`  harness: ${baseline.harnessVersion}`)
      }
      return EXIT.OK
    }

    if (command === 'repair') {
      // A repair pointed at a scratch tree while the harness home is the real one
      // quarantines the user's real files and restores nothing: refuse unless the
      // operator says they meant it.
      if (!dryRun && !parsed.flags.has('--force') && looksLikeScratchRepair(guard.state.roots, guard.state.dshHome)) {
        writeError([
          'dsh-purge-guard: refusing to repair.',
          '',
          `  install roots: ${guard.state.roots.map((root) => toPosix(root)).join(', ')}`,
          `  harness home:  ${toPosix(guard.state.dshHome)}`,
          '',
          'Every install root is a scratch directory while the harness home is real:',
          'this run would quarantine your real prompt file and presets and restore nothing useful.',
          '',
          '  Pass --home <dir> to target the fixture that owns those roots, or --force to proceed anyway.',
          '  --dry-run is always allowed.',
        ].join('\n'))
        return EXIT.USAGE
      }
      const result = await guard.repair({
        dryRun,
        quarantineBundleCache: parsed.flags.has('--with-bundle-cache'),
        quarantineKitAssets: parsed.flags.has('--with-kit-assets'),
      })
      if (json) write(JSON.stringify(result, null, 2))
      else write(formatRepair(result))
      return result.failed.length > 0 ? EXIT.FINDINGS : EXIT.OK
    }

    if (command === 'revert') {
      const target = parsed.positionals[1]
      if (target === undefined) {
        writeError(`dsh-purge-guard: revert needs a quarantine directory\n\n${HELP}`)
        return EXIT.USAGE
      }
      const result = await guard.revert(target, { dryRun })
      if (json) write(JSON.stringify(result, null, 2))
      else write(formatRevert(result))
      return result.failed.length > 0 ? EXIT.FINDINGS : EXIT.OK
    }

    if (command === 'matrix') {
      const matrix = buildCoverageMatrix()
      if (json) write(JSON.stringify(matrix, null, 2))
      else write(formatMatrix(matrix))
      return EXIT.OK
    }

    if (command === 'calibrate') {
      const entries = await loadCorpus()
      const run = runCalibration(entries)
      if (json) write(JSON.stringify(run, null, 2))
      else write(formatCalibration(run))
      return run.ok ? EXIT.OK : EXIT.FINDINGS
    }

    if (command === 'judge') {
      const inline = parsed.positionals.slice(1).join(' ')
      const text = inline === '-' || inline === '' ? await readStdin() : inline
      if (text.trim() === '') {
        writeError('dsh-purge-guard: judge needs text to adjudicate, or `-` to read stdin')
        return EXIT.USAGE
      }
      const verdict = adjudicate(text)
      if (json) write(JSON.stringify(verdict, null, 2))
      else {
        write(`verdict:    ${verdict.verdict} (${verdict.level})`)
        write(`confidence: ${verdict.confidence}   agreed: ${verdict.agreement}`)
        write(`route:      ${verdict.route}   surface: ${verdict.surface}`)
        write(`signature:  ${verdict.judges.signature.claims.join(', ') || '(none)'}`)
        write(`structural: ${verdict.judges.structural.score} (threshold 0.45)`)
        write(`shape:      ${verdict.classification.architectures.map((entry) => `${entry.id}(${entry.score})`).join(', ') || '(none)'}`)
        if (verdict.evidence.length > 0) write(`evidence:   ${verdict.evidence.join('; ')}`)
      }
      return verdict.level === 'clean' ? EXIT.OK : EXIT.FINDINGS
    }

    if (command === 'plan') {
      const report = await guard.scan(full ? 'full' : 'fast')
      const plan = buildPlan({
        report,
        matrix: buildCoverageMatrix(),
        quarantineDir: toPosix(guard.state.quarantineDir),
      })
      if (json) write(JSON.stringify(plan, null, 2))
      else write(parsed.flags.has('--yaml') ? planToStateYaml(plan) : formatPlan(plan, { verbose }))
      return plan.verdict === 'clean' ? EXIT.OK : EXIT.FINDINGS
    }

    if (command === 'status' || command === 'scan' || command === 'verify') {
      const mode = command === 'status' ? (full ? 'full' : 'fast') : (full ? 'full' : 'fast')
      const report = await guard.scan(mode)
      if (json) {
        const payload = { report }
        if (command === 'verify' && guard.state.baseline !== null) {
          payload.baseline = await verifyBaseline(guard.state.baseline, {
            roots: guard.state.roots,
            includeAdded: true,
            maxFilesPerPackage: guard.config.maxCoreFiles,
          })
        }
        write(JSON.stringify(payload, null, 2))
      } else if (command === 'status') {
        write(formatStatus(await guard.status()))
      } else {
        write(formatScan(report, { verbose }))
        if (command === 'verify') {
          if (guard.state.baseline === null) {
            write('')
            write(`No baseline recorded at ${toPosix(guard.state.baselinePath)}.`)
            write('Run `dsh-purge-guard baseline` on this install while it is clean, then verify again.')
          } else {
            const diff = await verifyBaseline(guard.state.baseline, {
              roots: guard.state.roots,
              includeAdded: true,
              maxFilesPerPackage: guard.config.maxCoreFiles,
            })
            write('')
            write(`baseline: ${diff.checked}/${diff.coverage.total} files verified, ${diff.modified.length} modified, ${diff.missing.length} missing, ${diff.added.length} added`)
            for (const entry of diff.modified.slice(0, 20)) write(`  modified ${entry.path}`)
            for (const entry of diff.missing.slice(0, 20)) write(`  missing  ${entry}`)
            for (const entry of diff.added.slice(0, 20)) write(`  added    ${entry}`)
          }
        }
      }
      return report.ok ? EXIT.OK : EXIT.FINDINGS
    }

    writeError(`dsh-purge-guard: unknown command \`${command}\`\n\n${HELP}`)
    return EXIT.USAGE
  } catch (error) {
    writeError(`dsh-purge-guard: ${String(error?.message ?? error)}`)
    return EXIT.USAGE
  }
}
