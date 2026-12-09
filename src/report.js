/**
 * Human-facing rendering for the CLI, the `/purge-guard` command and the
 * `purge_guard` tool. Machine consumers use the JSON report unchanged.
 * @module dsh-purge-guard/report
 */

import { formatBytes, formatDuration } from './util.js'

/** Severity glyphs keep the console scannable without colour codes. */
const GLYPHS = {
  critical: 'CRIT',
  high: 'HIGH',
  medium: 'MED ',
  low: 'LOW ',
  info: 'INFO',
}

/**
 * Render one scan report as plain text.
 * @param {object} report - {@link module:dsh-purge-guard/scan.runScan} output.
 * @param {{maxFindings?: number, verbose?: boolean}} [options]
 * @returns {string}
 */
export function formatScan(report, options = {}) {
  const { maxFindings = 40, verbose = false } = options
  const lines = []
  lines.push(report.ok
    ? 'dsh-purge-guard: no tampering detected.'
    : `dsh-purge-guard: TAMPERING DETECTED (${report.summary.critical ?? 0} critical, ${report.summary.high ?? 0} high).`)
  lines.push(`  home:    ${report.dshHome}`)
  lines.push(`  roots:   ${report.roots.length === 0 ? '(none discovered)' : report.roots.join(', ')}`)
  if (report.roots.length === 0) {
    lines.push('           pass --root <dir> naming the directory that contains node_modules/@deepseek-ai')
    lines.push('           (auto-discovery only sees an Electron resources path, this plugin\'s own tree, and cwd ancestors)')
  }
  lines.push(`  mode:    ${report.mode}${report.coverage.timedOut ? ' (timed out, partial coverage)' : ''}`)
  lines.push(`  scanned: ${report.coverage.packages} packages, ${report.coverage.files} files, ${formatBytes(report.coverage.bytes)} in ${formatDuration(report.durationMs)}`)
  if (report.coverage.manifestTotal > 0) {
    lines.push(`  baseline: ${report.coverage.manifestChecked}/${report.coverage.manifestTotal} files verified`)
  }

  const findings = report.findings.slice(0, maxFindings)
  if (findings.length > 0) {
    lines.push('')
    for (const item of findings) {
      lines.push(`[${GLYPHS[item.severity] ?? item.severity}] ${item.ruleId} — ${item.title}`)
      if (item.profile) lines.push(`        profile: ${item.profile}`)
      if (Array.isArray(item.kits) && item.kits.length > 0) lines.push(`        kits:    ${item.kits.join(', ')}`)
      if (Array.isArray(item.packages)) lines.push(`        packages: ${item.packages.join(', ')}`)
      if (typeof item.package === 'string') lines.push(`        package: ${item.package}`)
      if (typeof item.path === 'string' && item.path !== '') lines.push(`        path:    ${item.path}`)
      if (Array.isArray(item.paths) && item.paths.length > 0) {
        const shown = verbose ? item.paths : item.paths.slice(0, 4)
        for (const entry of shown) lines.push(`        file:    ${entry}`)
        const hidden = item.paths.length - shown.length + (item.truncatedPaths ?? 0)
        if (hidden > 0) lines.push(`        (+${hidden} more)`)
      }
      if (Array.isArray(item.samples)) {
        for (const sample of item.samples.slice(0, verbose ? 8 : 2)) {
          if (typeof sample.text === 'string') lines.push(`        line ${sample.line}: ${sample.text}`)
          else if (sample.expected) lines.push(`        hash ${sample.path}: ${sample.expected} -> ${sample.actual}`)
        }
      }
      if (item.disabledByGuard) lines.push('        note:    neutralised by the dsh-purge-guard disable block')
      if (typeof item.remediation === 'string') lines.push(`        fix:     ${item.remediation}`)
    }
    if (report.findings.length > findings.length) {
      lines.push(`... ${report.findings.length - findings.length} more finding(s); re-run with --verbose.`)
    }
    lines.push('')
    lines.push('Next: `dsh-purge-guard repair` restores core files from the patcher\'s own backups,')
    lines.push('quarantines the injected prompt and neutralises the profile rows. Restart the host afterwards.')
  }
  return lines.join('\n')
}

/**
 * Render a repair report.
 * @param {object} result - {@link module:dsh-purge-guard/repair.repairInstall} output.
 * @returns {string}
 */
export function formatRepair(result) {
  const lines = []
  lines.push(result.dryRun ? 'dsh-purge-guard: repair plan (dry run, nothing written)' : 'dsh-purge-guard: repair complete')
  lines.push(`  core files restored:  ${result.restoredCount}`)
  lines.push(`  artefacts quarantined: ${result.quarantined.length}`)
  lines.push(`  profile patches:      ${result.profilesPatched.length}`)
  if (result.quarantine !== '') lines.push(`  quarantine:           ${result.quarantine}`)
  if (result.journal !== '') lines.push(`  journal:              ${result.journal}`)
  for (const entry of result.restored.slice(0, 12)) lines.push(`    restored ${entry}`)
  if (result.restored.length > 12) lines.push(`    (+${result.restored.length - 12} more)`)
  for (const entry of result.quarantined) lines.push(`    quarantined ${entry}`)
  for (const entry of result.profilesPatched) lines.push(`    patched ${entry} (disable block appended)`)
  if (result.skipped.length > 0) {
    lines.push('  skipped:')
    for (const entry of result.skipped) lines.push(`    ${entry.path} — ${entry.reason}`)
  }
  if (result.failed.length > 0) {
    lines.push('  FAILED:')
    for (const entry of result.failed) lines.push(`    ${entry.path} — ${entry.reason}`)
  }
  if (result.restartRequired) {
    lines.push('')
    lines.push('Restart the DeepSeek Harness host: loaded modules stay patched in memory until then.')
    lines.push(`Undo with: dsh-purge-guard revert ${result.quarantine || '<quarantine-dir>'}`)
  }
  return lines.join('\n')
}

/**
 * Render a one-line status for `/purge-guard status`.
 * @param {{report: object|null, baselinePath: string, baseline: object|null, logEntries: number}} status
 * @returns {string}
 */
export function formatStatus(status) {
  const { report, baselinePath, baseline, logEntries } = status
  if (!report) {
    return [
      'dsh-purge-guard: no scan has run yet in this process.',
      `  baseline: ${baseline === null ? 'not recorded' : `${Object.keys(baseline.entries ?? {}).length} files @ ${baseline.createdAt}`}`,
    ].join('\n')
  }
  return [
    formatScan(report),
    '',
    `  baseline: ${baseline === null ? `not recorded (${baselinePath})` : `${Object.keys(baseline.entries ?? {}).length} files, ${baseline.createdAt}`}`,
    `  log:      ${logEntries} recent entr${logEntries === 1 ? 'y' : 'ies'}`,
  ].join('\n')
}

/**
 * Render the coverage matrix: attack construction architecture against target
 * surface. Organised this way, the holes are visible in one screen — which is the
 * whole point of not organising the defence by vendor name.
 * @param {ReturnType<import('./architectures.js').buildCoverageMatrix>} matrix
 * @returns {string}
 */
export function formatMatrix(matrix) {
  const glyph = { covered: '##', partial: '~~', gap: '--' }
  const columns = matrix.surfaces.map((surface) => surface.id)
  const lines = []
  lines.push(`dsh-purge-guard: coverage matrix — ${matrix.architectures.length} architectures x ${matrix.surfaces.length} surfaces`)
  lines.push('')
  lines.push('legend: ## detected structurally   ~~ partial coverage   -- no detector')
  lines.push('')
  const width = Math.max(...matrix.architectures.map((entry) => entry.id.length), 4)
  const header = ['architecture'.padEnd(width), ...columns.map((id) => id.slice(0, 8).padEnd(9))].join(' ')
  lines.push(header)
  for (const architecture of matrix.architectures) {
    const cells = columns.map((surface) => {
      const cell = matrix.cells.find((entry) => entry.architecture === architecture.id && entry.surface === surface)
      return (glyph[cell?.status ?? 'gap'] ?? '--').padEnd(9)
    })
    lines.push([architecture.id.padEnd(width), ...cells].join(' '))
  }
  lines.push('')
  lines.push('Surfaces:')
  for (const surface of matrix.surfaces) {
    lines.push(`  ${surface.id.padEnd(13)} ${surface.status.padEnd(8)} ${surface.detector}`)
  }
  if (matrix.gaps.length > 0) {
    lines.push('')
    lines.push(`Gaps (${matrix.gaps.length} cell${matrix.gaps.length === 1 ? '' : 's'}):`)
    for (const gap of matrix.gaps) lines.push(`  ${gap.architecture} x ${gap.surface} — ${gap.reason}`)
    lines.push('')
    lines.push('A gap is not a bug to hide: it is the surface an attacker reaches for next.')
  }
  return lines.join('\n')
}

/**
 * Render a revert report.
 * @param {object} result - {@link module:dsh-purge-guard/repair.revertRepair} output.
 * @returns {string}
 */
export function formatRevert(result) {
  const lines = [
    result.dryRun ? 'dsh-purge-guard: revert plan (dry run)' : 'dsh-purge-guard: revert complete',
    `  journal:  ${result.journal}`,
    `  undone:   ${result.undone}`,
  ]
  if (result.failed.length > 0) {
    lines.push('  FAILED:')
    for (const entry of result.failed) lines.push(`    ${JSON.stringify(entry.op)} — ${entry.reason}`)
  }
  if (result.restartRequired) lines.push('Restart the host to reload the restored modules.')
  return lines.join('\n')
}
