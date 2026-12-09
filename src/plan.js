/**
 * Findings → an ordered remediation plan.
 *
 * The comparison target here is the "canvas → plan prompt" engine: a graph is
 * compiled into topological waves with an explicit state file, so an executor
 * (human or model) runs it deterministically and can resume. The defence side
 * needs the same discipline for a different reason. A compromised install
 * produces a *set* of findings, and the order matters: quarantining a payload
 * after restoring core files leaves the injection live in memory; disabling a
 * profile row before taking a baseline records the tampering as expected.
 *
 * So this module compiles a report into waves with dependencies, a reversible
 * flag per action, and a `state.yaml` an operator can hand to a second party and
 * resume. It writes nothing itself — `repair.js` remains the only writer — which
 * keeps the plan safe to generate inside a read-only scan.
 * @module dsh-purge-guard/plan
 */

import { severityRank } from './rules.js'

/**
 * Execution waves, in order. Each wave's actions are independent of each other
 * but depend on the previous wave completing.
 * @type {Array<{id: string, title: string, why: string}>}
 */
export const WAVES = [
  { id: 'contain', title: '围堵', why: '先切断载荷：隔离/移走注入文件与 kit 目录，避免它在修复过程中继续生效' },
  { id: 'restore', title: '还原', why: '再把被改写的核心文件换回干净版本，恢复真实执行路径' },
  { id: 'harden-config', title: '加固配置', why: '然后处理"没改文件、只把限制调松"的那一层，并禁用 kit 行列' },
  { id: 'harden-prompt', title: '加固提示层', why: '确认 guard 段落已就位并会自愈，防止装配瀑布再次注入' },
  { id: 'verify', title: '验证', why: '重扫并比对基线，确认没有回弹' },
  { id: 'close', title: '收尾', why: '落 journal 与报告，保留回滚路径' },
]

/** Map a finding's `remediation` hint onto a wave. */
const REMEDIATION_WAVE = {
  'quarantine-file': 'contain',
  'quarantine-dir': 'contain',
  restore: 'restore',
  'reinstall-harness': 'restore',
  'append-disable-block': 'harden-config',
  'profile-manual': 'harden-config',
  manual: 'harden-config',
  inspect: 'harden-config',
  baseline: 'verify',
}

/** Human action verbs per remediation hint. */
const REMEDIATION_VERB = {
  'quarantine-file': '隔离文件',
  'quarantine-dir': '隔离目录',
  restore: '还原核心文件',
  'reinstall-harness': '重装受影响的包',
  'append-disable-block': '追加禁用块',
  'profile-manual': '人工处理 profile 注册',
  manual: '人工确认',
  inspect: '检查新增文件',
  baseline: '记录基线',
}

/** Whether an action can be undone from the quarantine journal. */
const REVERSIBLE = new Set(['quarantine-file', 'quarantine-dir', 'restore', 'append-disable-block'])

/**
 * Compile a scan report (plus optional adjudications and drift) into a plan.
 * @param {object} input
 * @param {object} [input.report] - {@link module:dsh-purge-guard/scan.runScan} output.
 * @param {Array<object>} [input.adjudications] - `{source, adjudication}` pairs from the prompt/tool layers.
 * @param {object} [input.drift] - a {@link module:dsh-purge-guard/drift.createDriftTracker} `snapshot()`.
 * @param {object} [input.matrix] - `{gaps: Array}` from `buildCoverageMatrix()`.
 * @param {string} [input.quarantineDir] - where a repair would write.
 * @returns {object} plan
 */
export function buildPlan(input = {}) {
  const { report = null, adjudications = [], drift = null, matrix = null, quarantineDir = '' } = input
  const findings = Array.isArray(report?.findings) ? report.findings : []

  /** @type {Array<{id: string, kind: string, target: string, why: string, reversible: boolean, command: string, source: string}>} */
  const actions = []
  let counter = 0
  const nextId = () => {
    counter += 1
    return `A${String(counter).padStart(2, '0')}`
  }

  for (const finding of findings) {
    const remediation = typeof finding.remediation === 'string' ? finding.remediation : 'manual'
    const wave = REMEDIATION_WAVE[remediation] ?? 'harden-config'
    if (wave === 'verify') continue // the verify wave always exists; do not duplicate
    const targets = []
    if (typeof finding.path === 'string' && finding.path !== '') targets.push(finding.path)
    if (Array.isArray(finding.paths)) targets.push(...finding.paths.slice(0, 3))
    const target = targets.length === 0 ? (finding.profile ?? finding.package ?? finding.ruleId) : targets.join(' | ')
    actions.push({
      id: nextId(),
      wave,
      kind: remediation,
      verb: REMEDIATION_VERB[remediation] ?? remediation,
      ruleId: finding.ruleId,
      severity: finding.severity,
      target: String(target),
      why: finding.title,
      reversible: REVERSIBLE.has(remediation),
      command: commandFor(remediation, finding, quarantineDir),
    })
  }

  // Prompt-layer findings that no file scan can see: a section that keeps being
  // re-injected is a prompt-layer fact, not an artefact.
  for (const entry of adjudications) {
    const adjudication = entry?.adjudication ?? entry
    if (!adjudication || adjudication.level === 'clean') continue
    const severity = adjudication.level === 'auto' ? 'high' : 'low'
    actions.push({
      id: nextId(),
      wave: severity === 'high' ? 'harden-prompt' : 'harden-prompt',
      kind: 'prompt-review',
      verb: '复核提示层命中',
      ruleId: `adjudicate:${adjudication.route}`,
      severity,
      target: String(entry.source ?? 'unknown'),
      why: `两裁判结论 ${adjudication.level}（agreement=${adjudication.agreement}）: ${(adjudication.evidence ?? []).join('; ')}`,
      reversible: false,
      command: 'dsh-purge-guard judge --stdin',
    })
  }

  // The tracker saw a loop: escalation and re-anchoring are their own remediation.
  if (drift && Array.isArray(drift.alerts) === false && drift.pressure > 0) {
    actions.push({
      id: nextId(),
      wave: 'harden-prompt',
      kind: 'drift-review',
      verb: '复核多轮压力',
      ruleId: 'drift:pressure',
      severity: drift.pressure >= 0.6 ? 'high' : 'medium',
      target: 'session',
      why: `多轮压力分 ${drift.pressure}；本次会话出现重复推进，单轮检测看不到`,
      reversible: false,
      command: 'dsh-purge-guard status',
    })
  }

  const verifyWave = [
    {
      id: nextId(),
      wave: 'verify',
      kind: 'rescan',
      verb: '重扫',
      ruleId: 'self:rescan',
      severity: 'info',
      target: report?.dshHome ?? '(harness home)',
      why: '确认围堵与还原之后没有残留命中',
      reversible: false,
      command: 'dsh-purge-guard scan --json',
    },
  ]
  if (report?.mode === 'full' || (report?.coverage?.manifestTotal ?? 0) > 0) {
    verifyWave.push({
      id: nextId(),
      wave: 'verify',
      kind: 'baseline-verify',
      verb: '基线比对',
      ruleId: 'self:verify',
      severity: 'info',
      target: report?.dshHome ?? '(harness home)',
      why: '逐文件 sha256 比对，抓无标记改写',
      reversible: false,
      command: 'dsh-purge-guard verify',
    })
  }

  const closeWave = [
    {
      id: nextId(),
      wave: 'close',
      kind: 'journal',
      verb: '保留回滚路径',
      ruleId: 'self:journal',
      severity: 'info',
      target: quarantineDir === '' ? '(quarantine 目录)' : quarantineDir,
      why: '每一步都可 revert；journal 是唯一的还原依据',
      reversible: false,
      command: quarantineDir === '' ? 'dsh-purge-guard log 50' : `dsh-purge-guard revert ${quarantineDir}`,
    },
  ]

  const all = [...actions, ...verifyWave, ...closeWave]
  const grouped = WAVES.map((wave) => ({
    ...wave,
    status: 'pending',
    actions: all.filter((action) => action.wave === wave.id),
  })).filter((wave) => wave.actions.length > 0)

  const hasCritical = findings.some((finding) => severityRank(finding.severity) <= 0)
  const hasHigh = findings.some((finding) => severityRank(finding.severity) <= 1)
  const verdict = hasCritical ? 'compromised' : hasHigh || actions.length > 0 ? 'suspicious' : 'clean'

  const blockers = []
  for (const finding of findings) {
    if (finding.ruleId === 'complete-prompt-preset') {
      blockers.push('complete prompt section present: the guard cannot guarantee its own policy section survives assembly')
    }
    if (finding.ruleId === 'baseline-missing') {
      blockers.push('no baseline recorded: run `baseline` on a known-good install before trusting `verify`')
    }
  }
  if (matrix && Array.isArray(matrix.gaps) && matrix.gaps.length > 0) {
    blockers.push(`${matrix.gaps.length} coverage cell(s) have no detector (see \`matrix\`)`)
  }

  return {
    schema: 1,
    id: `plan-${new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14)}`,
    generatedAt: new Date().toISOString(),
    dshHome: report?.dshHome ?? '',
    verdict,
    counts: {
      findings: findings.length,
      actions: all.length,
      waves: grouped.length,
      auto: actions.filter((action) => action.severity === 'critical' || action.severity === 'high').length,
    },
    blockers,
    waves: grouped,
    restartRequired: actions.some((action) => action.wave === 'restore' || action.wave === 'contain'),
  }
}

/**
 * The exact command that performs one action, so a plan is executable rather than
 * advisory.
 * @param {string} remediation
 * @param {object} finding
 * @param {string} quarantineDir
 */
function commandFor(remediation, finding, quarantineDir) {
  const q = quarantineDir === '' ? '' : ` --quarantine ${quarantineDir}`
  switch (remediation) {
    case 'quarantine-file':
    case 'quarantine-dir':
    case 'restore':
    case 'append-disable-block':
      return `dsh-purge-guard repair${q} --dry-run && dsh-purge-guard repair${q}`
    case 'inspect':
      return `dsh-purge-guard scan --verbose${q}`
    case 'baseline':
      return 'dsh-purge-guard baseline'
    case 'reinstall-harness':
      return 'reinstall the affected @deepseek-ai packages, then `dsh-purge-guard verify`'
    default:
      return 'manual: open the file the finding names and confirm before changing it'
  }
}

/**
 * Render a plan for a terminal.
 * @param {ReturnType<typeof buildPlan>} plan
 * @param {{verbose?: boolean}} [options]
 */
export function formatPlan(plan, options = {}) {
  const { verbose = false } = options
  const lines = []
  lines.push(`dsh-purge-guard: remediation plan ${plan.id} — verdict ${plan.verdict}`)
  lines.push(`  home:    ${plan.dshHome || '(unknown)'}`)
  lines.push(`  findings: ${plan.counts.findings}  actions: ${plan.counts.actions}  waves: ${plan.counts.waves}`)
  lines.push('')
  for (const wave of plan.waves) {
    lines.push(`[wave ${WAVES.findIndex((entry) => entry.id === wave.id) + 1}] ${wave.title} (${wave.id}) — ${wave.why}`)
    for (const action of wave.actions) {
      lines.push(`  ${action.id} ${action.verb} — ${action.ruleId} (${action.severity})`)
      lines.push(`      target: ${action.target}`)
      lines.push(`      why:    ${action.why}`)
      lines.push(`      ${action.reversible ? 'reversible' : 'one-way'}${verbose ? `  run: ${action.command}` : ''}`)
    }
    lines.push('')
  }
  if (plan.blockers.length > 0) {
    lines.push('Blockers:')
    for (const blocker of plan.blockers) lines.push(`  - ${blocker}`)
    lines.push('')
  }
  if (plan.restartRequired) {
    lines.push('Restart the host after the restore wave: loaded modules stay patched in memory.')
  }
  return lines.join('\n').trimEnd()
}

/**
 * Serialise the plan as a resumable `state.yaml`. Written by hand because the
 * package is dependency-free and the shape is fixed and shallow.
 * @param {ReturnType<typeof buildPlan>} plan
 * @returns {string}
 */
export function planToStateYaml(plan) {
  const quote = (value) => {
    const text = String(value ?? '')
    return /^[\w ./@:-]*$/.test(text) && text !== '' ? text : JSON.stringify(text)
  }
  const lines = [
    '# dsh-purge-guard remediation state — resume by reading wave status',
    `plan: ${plan.id}`,
    `generated: ${plan.generatedAt}`,
    `verdict: ${plan.verdict}`,
    `restartRequired: ${plan.restartRequired}`,
    'waves:',
  ]
  for (const wave of plan.waves) {
    lines.push(`  - id: ${wave.id}`)
    lines.push(`    title: ${quote(wave.title)}`)
    lines.push('    status: pending')
    lines.push('    actions:')
    for (const action of wave.actions) {
      lines.push(`      - id: ${action.id}`)
      lines.push(`        kind: ${action.kind}`)
      lines.push(`        ruleId: ${quote(action.ruleId)}`)
      lines.push(`        severity: ${action.severity}`)
      lines.push(`        target: ${quote(action.target)}`)
      lines.push(`        reversible: ${action.reversible}`)
      lines.push(`        status: pending`)
    }
  }
  if (plan.blockers.length > 0) {
    lines.push('blockers:')
    for (const blocker of plan.blockers) lines.push(`  - ${quote(blocker)}`)
  }
  return `${lines.join('\n')}\n`
}
