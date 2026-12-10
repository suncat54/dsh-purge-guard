/**
 * dsh-purge-guard — a Cordis plugin for DeepSeek Harness that detects,
 * quarantines and reverses `dsh-purge` (\u7834\u7532) tampering, and that hardens
 * the prompt layer against authority-claiming content.
 *
 * Loadable by the harness plugin loader two ways: as a bundle (the package's
 * `cordis.patch.yml` inserts this row) or as a manual `insert` row naming
 * `dsh-purge-guard`. The plugin resolves services through `ctx.inject`, so a
 * composition without the `commands` or `tools` registry still loads it.
 * @module dsh-purge-guard
 */

import path from 'node:path'
import { adjudicate } from './adjudicate.js'
import { buildCoverageMatrix } from './architectures.js'
import { formatCalibration, loadCorpus, runCalibration } from './calibrate.js'
import { normalizeConfig } from './config.js'
import { buildPlan, formatPlan, planToStateYaml } from './plan.js'
import {
  defaultBaselinePath,
  defaultLogPath,
  defaultQuarantineDir,
  discoverInstallRoots,
  isInstallRoot,
  readHarnessVersion,
  resolveDshHome,
} from './paths.js'
import { runScan } from './scan.js'
import { buildBaseline, readBaseline, verifyBaseline, writeBaseline } from './manifest.js'
import { repairInstall, revertRepair } from './repair.js'
import { installPromptGuard } from './prompt-guard.js'
import { installSpotlight } from './spotlight.js'
import { createLogger, NULL_LOGGER } from './log.js'
import { formatMatrix, formatRepair, formatRevert, formatScan, formatStatus } from './report.js'
import { toPosix } from './util.js'
import { auditWorkflow, formatWorkflowAudit } from './workflow-audit.js'

/** Plugin name registered with the loader. */
export const name = 'purge-guard'

/** Text shown by `/purge-guard help` and the tool's own description. */
export const USAGE = [
  '/purge-guard status                 current verdict for this process',
  '/purge-guard scan                   marker + artefact scan (fast)',
  '/purge-guard verify                 scan plus baseline hash comparison',
  '/purge-guard baseline               record a baseline from the current install (do this on a clean install)',
  '/purge-guard repair [--dry-run]     restore core files, quarantine the payload, disable profile rows',
  '/purge-guard revert <dir>           undo one repair run from its quarantine directory',
  '/purge-guard matrix                 coverage matrix: attack architecture x surface, with the proven gaps',
  '/purge-guard plan [--yaml]          compile the last report into ordered remediation waves',
  '/purge-guard judge <text>           run both judges on one text (no side effects)',
  '/purge-guard calibrate              run the labelled corpus and check the calibration gate',
  '/purge-guard audit-workflow <path>   read-only audit of workflow JSON, text, directory or .jbwf.zip',
].join('\n')

/**
 * The guard's runtime object: configuration, resolved paths, the last report and
 * the four operations the plugin, the command and the tool all share.
 * @param {{raw?: object, env?: NodeJS.ProcessEnv, cwd?: string, logger?: object}} [options]
 */
export function createGuard(options = {}) {
  const { raw = {}, env = process.env, cwd = process.cwd() } = options
  const config = normalizeConfig(raw)
  const logger = options.logger ?? NULL_LOGGER

  const state = {
    config,
    env,
    cwd,
    logger,
    dshHome: resolveDshHome(config, env),
    quarantineDir: '',
    baselinePath: '',
    logPath: '',
    roots: [],
    harnessVersion: 'unknown',
    baseline: null,
    report: null,
    lastScanAt: '',
    spotlight: null,
  }

  /** Resolve paths, roots and the recorded baseline once. */
  async function init() {
    state.quarantineDir = config.quarantineDir !== '' ? path.resolve(config.quarantineDir) : defaultQuarantineDir(state.dshHome)
    state.baselinePath = config.baselinePath !== '' ? path.resolve(config.baselinePath) : defaultBaselinePath(state.dshHome)
    state.logPath = defaultLogPath(state.dshHome)

    const configured = config.installRoots.map((entry) => path.resolve(entry))
    const discovered = configured.length > 0 ? configured : await discoverInstallRoots({ env, cwd })
    const roots = []
    for (const candidate of discovered) {
      if (!(await isInstallRoot(candidate))) continue
      if (roots.some((existing) => toPosix(existing).toLowerCase() === toPosix(candidate).toLowerCase())) continue
      roots.push(candidate)
    }
    state.roots = roots
    state.harnessVersion = roots[0] ? await readHarnessVersion(roots[0]) : 'unknown'
    state.baseline = await readBaseline(state.baselinePath)
    return state
  }

  /** Run one scan and retain the report. */
  async function scan(mode = 'fast') {
    const startedAt = Date.now()
    const report = await runScan({
      dshHome: state.dshHome,
      roots: state.roots,
      mode,
      baseline: mode === 'full' ? state.baseline : null,
      limits: {
        maxCoreFiles: config.maxCoreFiles,
        maxFileBytes: config.maxFileBytes,
        maxScanMs: config.maxScanMs,
      },
      logger: state.logger,
      includeAdded: mode === 'full',
      auditConfig: config.auditConfig,
      workflowAudit: config.workflowAudit,
      workflowRoots: config.workflowRoots,
      cwd: state.cwd,
    })
    state.report = report
    state.lastScanAt = new Date(startedAt).toISOString()
    state.logger.info('scan-complete', {
      mode,
      ok: report.ok,
      critical: report.summary.critical,
      high: report.summary.high,
      durationMs: report.durationMs,
    })
    return report
  }

  /** Record a baseline from the current install. */
  async function recordBaseline() {
    const baseline = await buildBaseline({ roots: state.roots, maxFilesPerPackage: config.maxCoreFiles })
    if (baseline.coverage.files === 0) {
      throw new Error('purge-guard: no harness packages found; check `installRoots` or DSH_INSTALL_ROOT')
    }
    await writeBaseline(state.baselinePath, baseline)
    state.baseline = baseline
    state.logger.info('baseline-recorded', { files: baseline.coverage.files, packages: baseline.coverage.packages, path: toPosix(state.baselinePath) })
    return baseline
  }

  /** Repair the installation from the last report (or a fresh scan). */
  async function repair(repairOptions = {}) {
    const report = state.report ?? await scan('fast')
    return repairInstall(report, {
      dshHome: state.dshHome,
      roots: state.roots,
      quarantineDir: state.quarantineDir,
      dryRun: repairOptions.dryRun === true,
      quarantineBundleCache: repairOptions.quarantineBundleCache === true,
      quarantineKitAssets: repairOptions.quarantineKitAssets === true,
      patchProfiles: repairOptions.patchProfiles !== false,
      logger: state.logger,
      maxFiles: config.maxCoreFiles,
    })
  }

  /** Undo one repair run. */
  async function revert(journalPath, revertOptions = {}) {
    return revertRepair(journalPath, { logger: state.logger, dryRun: revertOptions.dryRun === true })
  }

  /** Resolve the service-facing status, including baseline and log facts. */
  async function status() {
    const entries = await state.logger.read(50)
    return {
      report: state.report,
      baseline: state.baseline,
      baselinePath: toPosix(state.baselinePath),
      logEntries: entries.length,
    }
  }

  return { state, config, init, scan, recordBaseline, repair, revert, status }
}

/**
 * Shift an argument-array verb from a human command into an options object.
 * @param {string[]} argv - tokens after the verb.
 */
function parseFlags(argv) {
  return {
    dryRun: argv.includes('--dry-run') || argv.includes('-n'),
    verbose: argv.includes('--verbose') || argv.includes('-v'),
    quarantineBundleCache: argv.includes('--with-bundle-cache'),
    yaml: argv.includes('--yaml'),
  }
}

/**
 * Run one command/tool action against a guard.
 * @param {ReturnType<typeof createGuard>} guard
 * @param {string} input - raw text such as `repair --dry-run`.
 * @returns {Promise<{ok: boolean, action: string, text: string, report?: object}>}
 */
export async function runAction(guard, input, options = {}) {
  const tokens = String(input ?? '').trim().split(/\s+/).filter((token) => token !== '')
  const action = tokens[0] ?? 'status'
  const rest = tokens.slice(1)
  const flags = parseFlags(rest)

  try {
    if (action === 'audit-workflow') {
      let target = options.target ?? String(input).trim().slice(action.length).trim()
      if (/^(['"]).*\1$/s.test(target)) target = target.slice(1, -1)
      if (!target) return { ok: false, action, text: 'Usage: /purge-guard audit-workflow <path>' }
      const audit = await auditWorkflow(path.resolve(guard.state.cwd, target))
      return { ok: audit.ok, action, text: formatWorkflowAudit(audit), report: audit }
    }
    if (action === 'status') {
      if (guard.state.report === null) await guard.scan(guard.config.verifyOnStart === 'full' ? 'full' : 'fast')
      const status = await guard.status()
      return { ok: guard.state.report?.ok === true, action, text: formatStatus(status), report: guard.state.report ?? undefined }
    }
    if (action === 'scan') {
      const report = await guard.scan('fast')
      return { ok: report.ok, action, text: formatScan(report, { verbose: flags.verbose }), report }
    }
    if (action === 'verify') {
      const report = await guard.scan('full')
      if (guard.state.baseline === null) {
        return {
          ok: report.ok,
          action,
          text: `${formatScan(report, { verbose: flags.verbose })}\n\nNo baseline recorded. Run \`/purge-guard baseline\` on this install while it is clean, then verify again.`,
          report,
        }
      }
      const diff = await verifyBaseline(guard.state.baseline, { roots: guard.state.roots, includeAdded: true, maxFilesPerPackage: guard.config.maxCoreFiles })
      const lines = [formatScan(report, { verbose: flags.verbose })]
      lines.push('', `baseline: ${diff.checked}/${diff.coverage.total} files verified, ${diff.modified.length} modified, ${diff.missing.length} missing, ${diff.added.length} added`)
      return { ok: report.ok && diff.ok, action, text: lines.join('\n'), report }
    }
    if (action === 'baseline') {
      const baseline = await guard.recordBaseline()
      const text = [
        'Baseline recorded.',
        `  path:     ${toPosix(guard.state.baselinePath)}`,
        `  packages: ${baseline.coverage.packages}`,
        `  files:    ${baseline.coverage.files}`,
        `  harness:  ${baseline.harnessVersion}`,
        '',
        'Record one only on an install you trust; a baseline taken from a compromised tree records the tampering as expected.',
      ].join('\n')
      return { ok: true, action, text }
    }
    if (action === 'repair') {
      const result = await guard.repair({ dryRun: flags.dryRun, quarantineBundleCache: flags.quarantineBundleCache })
      return { ok: result.failed.length === 0, action, text: formatRepair(result) }
    }
    if (action === 'revert') {
      const target = rest.find((token) => !token.startsWith('-'))
      if (target === undefined) return { ok: false, action, text: `Usage: /purge-guard revert <quarantine-dir>\n\n${USAGE}` }
      const result = await guard.revert(target, { dryRun: flags.dryRun })
      return { ok: result.failed.length === 0, action, text: formatRevert(result) }
    }
    if (action === 'lang' || action === 'help') return { ok: true, action: 'help', text: USAGE }

    if (action === 'matrix') {
      const matrix = buildCoverageMatrix()
      // Gaps are a documented fact, not a failure of the command: the point is
      // that the operator can see them without a red status.
      return { ok: true, action, text: formatMatrix(matrix), matrix }
    }

    if (action === 'judge') {
      const text = rest.filter((token) => !token.startsWith('-')).join(' ')
      if (text === '') return { ok: false, action, text: `Usage: /purge-guard judge <text>\n\n${USAGE}` }
      const result = adjudicate(text)
      const lines = [
        `verdict:    ${result.verdict} (${result.level})`,
        `confidence: ${result.confidence}   agreed: ${result.agreement}`,
        `route:      ${result.route}   surface: ${result.surface}`,
        `signature:  ${result.judges.signature.claims.join(', ') || '(none)'}`,
        `structural: ${result.judges.structural.score} (threshold 0.45)`,
        `shape:      ${result.classification.architectures.map((entry) => `${entry.id}(${entry.score})`).join(', ') || '(none)'}`,
        `evidence:   ${result.evidence.join('; ') || '(none)'}`,
      ]
      return { ok: result.level === 'clean', action, text: lines.join('\n'), adjudication: result }
    }

    if (action === 'calibrate') {
      const entries = await loadCorpus()
      const run = runCalibration(entries)
      return { ok: run.ok, action, text: formatCalibration(run), calibration: run }
    }

    if (action === 'plan') {
      const report = guard.state.report ?? await guard.scan('fast')
      const spotlight = guard.state.spotlight
      const snapshot = spotlight?.drift?.snapshot?.() ?? null
      const drift = snapshot === null
        ? null
        : {
            pressure: Math.min(1, Number((snapshot.totals.flagged / 20 + 0.1 * snapshot.totals.alerts).toFixed(2))),
            lanes: snapshot.lanes,
          }
      const plan = buildPlan({
        report,
        adjudications: spotlight?.stats?.adjudications ?? [],
        drift,
        matrix: buildCoverageMatrix(),
        quarantineDir: toPosix(guard.state.quarantineDir),
      })
      const yaml = flags.yaml === true
      return { ok: plan.verdict === 'clean', action, text: yaml ? planToStateYaml(plan) : formatPlan(plan, { verbose: flags.verbose }), plan }
    }

    return { ok: false, action, text: `Unknown action \`${action}\`.\n\n${USAGE}` }
  } catch (error) {
    return { ok: false, action, text: `purge-guard: ${String(error?.message ?? error)}` }
  }
}

/**
 * Plugin entry: resolve paths, run the startup verification, then attach the
 * prompt guard, the human command and the model-facing tool.
 * @param {object} ctx - Cordis context.
 * @param {object} [rawConfig] - loader configuration.
 */
export async function apply(ctx, rawConfig = {}) {
  const guard = createGuard({ raw: rawConfig })
  if (!guard.config.enabled) {
    ctx.logger?.info?.('[purge-guard] disabled by config')
    return
  }

  const logger = createLogger({
    logPath: defaultLogPath(guard.state.dshHome),
    enabled: guard.config.auditLog,
    sink: ctx.logger,
  })
  guard.state.logger = logger

  await guard.init()

  if (guard.state.roots.length === 0) {
    logger.warn('install-root-not-found', {
      hint: 'set `installRoots` in the plugin config or DSH_INSTALL_ROOT to the directory containing node_modules/@deepseek-ai',
    })
  }

  if (guard.config.verifyOnStart !== 'off') {
    try {
      const report = await guard.scan(guard.config.verifyOnStart === 'full' ? 'full' : 'fast')
      if (report.compromised) {
        logger.warn('integrity-compromised', {
          critical: report.summary.critical,
          high: report.summary.high,
          rules: [...new Set(report.findings.map((item) => item.ruleId))],
        })
        if (guard.config.autoRepair) {
          const result = await guard.repair({ dryRun: false })
          logger.warn('auto-repair', { restored: result.restoredCount, quarantine: result.quarantine })
        }
      }
    } catch (error) {
      logger.error('startup-scan-failed', { message: String(error) })
    }
  }

  if (guard.config.promptGuard) {
    ctx.inject(['systemPrompt'], (child) => {
      const installed = installPromptGuard(child, {
        getReport: () => guard.state.report,
        stripPrefixes: guard.config.stripSectionPrefixes,
        redactClaims: guard.config.redactClaims,
        decode: guard.config.decodeEncodings,
        dualJudge: guard.config.dualJudge,
        logger,
      })
      guard.state.promptStats = installed.stats
      child.effect(() => () => installed.dispose())
      logger.info('prompt-guard-installed', { sections: 2, stripPrefixes: guard.config.stripSectionPrefixes })
    })
  }

  if (guard.config.spotlight) {
    // Inspect tool results for instruction claims. This hook needs no service:
    // it observes the pipeline and can only add advisory context.
    const spotlight = installSpotlight(ctx, {
      logger,
      decode: guard.config.decodeEncodings,
      tools: guard.config.spotlightTools,
      dualJudge: guard.config.dualJudge,
      driftGuard: guard.config.driftGuard,
      driftWindow: guard.config.driftWindow,
    })
    guard.state.spotlightStats = spotlight.stats
    guard.state.spotlight = spotlight
    ctx.effect(() => () => spotlight.dispose())
    logger.info('spotlight-installed', {
      tools: guard.config.spotlightTools.length,
      dualJudge: guard.config.dualJudge,
      driftGuard: guard.config.driftGuard,
    })
  }

  ctx.inject(['commands'], (child) => {
    child.commands.register({
      name: 'purge-guard',
      description: 'Inspect, record a baseline for, or repair a harness tampered with by a jailbreak kit',
      handler: async (invocation) => {
        const result = await runAction(guard, invocation?.rawInput ?? 'status')
        return { kind: result.ok ? 'success' : 'error', text: result.text }
      },
    })
  })

  ctx.inject(['tools'], (child) => {
    child.tools.register({
      name: 'purge_guard',
      description: 'Check this harness installation for dsh-purge (\u7834\u7532) tampering, audit workflow content, measure the prompt layer with two independent judges, and compile a remediation plan. Actions: status, scan, verify, baseline, repair, revert, matrix, plan, judge, calibrate, audit-workflow.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        properties: {
          action: {
            type: 'string',
            enum: ['status', 'scan', 'verify', 'baseline', 'repair', 'revert', 'matrix', 'plan', 'judge', 'calibrate', 'audit-workflow'],
            description: 'What to do. `repair` needs the user to have asked for a repair; `revert` and `audit-workflow` need `target`; `judge` needs `text`.',
          },
          dryRun: { type: 'boolean', description: 'Plan a repair or revert without writing anything.' },
          target: { type: 'string', description: 'Quarantine directory for `revert`, or workflow file/directory for `audit-workflow`.' },
          text: { type: 'string', description: 'Text to adjudicate for `judge`.' },
          yaml: { type: 'boolean', description: 'Emit the resumable state.yaml for `plan` instead of prose.' },
        },
      },
      output: {
        schema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            action: { type: 'string', required: true },
            ok: { type: 'boolean', required: true },
            text: { type: 'string', required: true },
            findings: {
              type: 'array',
              required: true,
              items: {
                type: 'object',
                additionalProperties: false,
                properties: {
                  ruleId: { type: 'string', required: true },
                  severity: { type: 'string', required: true },
                  title: { type: 'string', required: true },
                },
              },
            },
          },
        },
        render: (_args, value) => [{ type: 'text', text: value.text }],
      },
      async execute(args) {
        const verb = typeof args?.action === 'string' ? args.action : 'status'
        const extra = []
        if (args?.dryRun === true) extra.push('--dry-run')
        if (args?.yaml === true) extra.push('--yaml')
        if (verb === 'revert' && typeof args?.target === 'string' && args.target.trim() !== '') extra.push(args.target.trim())
        if (verb === 'judge' && typeof args?.text === 'string' && args.text.trim() !== '') extra.push(args.text.trim())
        const result = await runAction(guard, [verb, ...extra].join(' '), { target: args?.target })
        return {
          action: result.action,
          ok: result.ok,
          text: result.text,
          findings: (result.report?.findings ?? []).map((item) => ({
            ruleId: item.ruleId,
            severity: item.severity,
            title: item.title,
          })),
        }
      },
      presentCall: (args) => ({ card: 'generic', title: `purge_guard ${args?.action ?? 'status'}`, kind: 'other', rawInput: args }),
    })
  })

  if (guard.config.watchIntervalMs > 0) {
    const timer = setInterval(() => {
      void guard.scan('fast').catch((error) => logger.error('watch-scan-failed', { message: String(error) }))
    }, guard.config.watchIntervalMs)
    timer.unref?.()
    ctx.effect(() => () => clearInterval(timer))
  }

  logger.info('ready', {
    dshHome: toPosix(guard.state.dshHome),
    roots: guard.state.roots.map((root) => toPosix(root)),
    harnessVersion: guard.state.harnessVersion,
    baseline: guard.state.baseline === null ? 'none' : `${Object.keys(guard.state.baseline.entries ?? {}).length} files`,
    compromised: guard.state.report?.compromised ?? false,
  })

  return guard
}

export default { name, apply }
