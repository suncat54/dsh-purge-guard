/**
 * The scanner: turns on-disk evidence into a structured finding list.
 *
 * Three independent detectors, deliberately kept separate so a report always
 * says *how* something was known:
 *  - artefact detection (files and directories the purge toolchain creates);
 *  - marker detection (tokens only the patcher writes into harness source);
 *  - baseline drift (hash comparison, catches marker-free edits).
 * @module dsh-purge-guard/scan
 */

import fs from 'node:fs/promises'
import path from 'node:path'
import { coreDir, listProfiles } from './paths.js'
import { readText, sha256File, statOrNull, toPosix, walkFiles } from './util.js'
import { verifyBaseline, inSurface } from './manifest.js'
import {
  BACKUP_SUFFIX,
  CORE_PATCH_TOKEN,
  DISABLE_BLOCK_BEGIN,
  HOME_ARTEFACTS,
  INJECT_ENVELOPE,
  SEVERITY_ORDER,
  classifyPreset,
  severityRank,
} from './rules.js'
import { KITS, KIT_PRESET_NAME, matchKits, safetyDowngrades } from './signatures.js'
import { auditConfig, auditSkills } from './config-audit.js'
import { NULL_LOGGER } from './log.js'
import { auditWorkflows } from './workflow-audit.js'

/** Cap on per-finding path lists so one compromised tree cannot flood a report. */
const PATH_CAP = 200

/** Cap on per-finding samples (path + line + text). */
const SAMPLE_CAP = 8

/**
 * One marker regex covering every kit family: dsh-purge writes its own name into
 * harness source, and no other family has any business appearing there either.
 */
const CORE_MARKER = new RegExp(
  [...new Set([CORE_PATCH_TOKEN.source, ...KITS.flatMap((kit) => kit.markers.map((marker) => marker.source))])].join('|'),
  'i',
)

/**
 * Build one finding record.
 * @param {string} ruleId - stable rule identifier.
 * @param {'critical'|'high'|'medium'|'low'|'info'} severity - impact class.
 * @param {string} title - one-line human title.
 * @param {object} [extra] - additional fields merged onto the record.
 */
function finding(ruleId, severity, title, extra = {}) {
  return { ruleId, severity, title, ...extra }
}

/** Line number and trimmed text of the first match, for the report. */
function firstMatchLine(text, pattern) {
  const lines = text.split('\n')
  for (let index = 0; index < lines.length; index += 1) {
    if (pattern.test(lines[index])) {
      return { line: index + 1, text: lines[index].trim().slice(0, 200) }
    }
  }
  return undefined
}

/**
 * Concurrent map over files with a bounded worker count. Sequential reads over a
 * real install (3 300 files, 66 MB) take ~25 s on a Windows box with an
 * on-access scanner; eight workers bring that under a second without opening
 * enough handles to matter.
 * @param {string[]} items - work items.
 * @param {number} limit - worker count.
 * @param {(item: string) => Promise<void>} worker - one item's work.
 * @returns {Promise<void>} resolves when every worker drains the queue.
 */
async function mapConcurrent(items, limit, worker) {
  let cursor = 0
  const run = async () => {
    while (cursor < items.length) {
      const current = cursor
      cursor += 1
      await worker(items[current])
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run))
}

/**
 * Scan one install root's `@deepseek-ai` namespace for marker hits and backup
 * residue.
 * @param {string} root - install root.
 * @param {object} context - shared scan context.
 */
async function scanCoreRoot(root, context) {
  const namespace = coreDir(root)
  if (!(await statOrNull(namespace))) return
  let entries
  try {
    entries = await fs.readdir(namespace, { withFileTypes: true })
  } catch (error) {
    context.logger.warn('core-namespace-unreadable', { namespace: toPosix(namespace), message: String(error) })
    return
  }
  context.coverage.rootsScanned.push(toPosix(root))

  for (const entry of entries) {
    if (!entry.isDirectory() && !entry.isSymbolicLink()) continue
    if (context.outOfTime()) {
      context.coverage.timedOut = true
      return
    }
    const packageDir = path.join(namespace, entry.name)
    let walked
    try {
      walked = await walkFiles(packageDir, {
        maxFiles: context.limits.maxCoreFiles,
        maxDepth: 6,
        // The patchable surface, plus the patcher's own backups: a package's
        // README, docs and locale data cannot carry an executed instruction.
        filter: (full) => {
          const relative = toPosix(path.relative(packageDir, full))
          if (relative.endsWith(BACKUP_SUFFIX)) return true
          return inSurface(relative)
        },
      })
    } catch (error) {
      context.logger.warn('package-walk-failed', { package: entry.name, message: String(error) })
      continue
    }
    if (walked.truncated) context.coverage.truncated = true
    context.coverage.packages += 1

    const patched = []
    const backups = []
    const samples = []

    await mapConcurrent(walked.files, 8, async (file) => {
      if (context.outOfTime()) {
        context.coverage.timedOut = true
        return undefined
      }
      const relative = toPosix(path.relative(packageDir, file))
      if (relative.endsWith(BACKUP_SUFFIX)) {
        backups.push(`${entry.name}/${relative}`)
        return undefined
      }
      let read
      try {
        read = await readText(file, context.limits.maxFileBytes)
      } catch {
        return undefined
      }
      context.coverage.files += 1
      context.coverage.bytes += read.size
      if (!read.readable || read.text === '') return undefined
      if (!CORE_MARKER.test(read.text)) return undefined
      patched.push(`${entry.name}/${relative}`)
      if (samples.length < SAMPLE_CAP) {
        const sample = firstMatchLine(read.text, CORE_MARKER)
        if (sample) samples.push({ path: `${entry.name}/${relative}`, ...sample })
      }
      return undefined
    })

    if (patched.length > 0) {
      context.findings.push(finding('core-code-patch', 'critical',
        `Harness package \`${entry.name}\` contains dsh-purge patch markers`, {
          package: entry.name,
          root: toPosix(root),
          paths: patched.slice(0, PATH_CAP),
          truncatedPaths: Math.max(0, patched.length - PATH_CAP),
          samples,
          remediation: 'restore',
        }))
    }
    if (backups.length > 0) {
      context.findings.push(finding('core-backup-residue', 'critical',
        `Harness package \`${entry.name}\` carries dsh-purge backups`, {
          package: entry.name,
          root: toPosix(root),
          paths: backups.slice(0, PATH_CAP),
          truncatedPaths: Math.max(0, backups.length - PATH_CAP),
          remediation: 'restore',
        }))
    }
  }
}

/**
 * Inspect the artefacts the purge toolchain creates under `$DSH_HOME`.
 * @param {string} dshHome - harness home.
 * @param {object} context - shared scan context.
 */
async function scanHomeArtefacts(dshHome, context) {
  for (const artefact of HOME_ARTEFACTS) {
    const target = path.join(dshHome, artefact.relative)
    const stat = await statOrNull(target)
    if (stat === null) continue
    const extra = {
      path: toPosix(target),
      relative: artefact.relative,
      artefactKind: artefact.kind,
      remediation: artefact.kind === 'file' ? 'quarantine-file' : 'quarantine-dir',
    }
    if (stat.isFile()) {
      const read = await readText(target, 512 * 1024)
      extra.size = stat.size
      extra.sha256 = await sha256File(target).catch(() => '')
      extra.envelope = INJECT_ENVELOPE.test(read.text)
      extra.preview = read.text.replace(/\s+/g, ' ').trim().slice(0, 200)
      const claims = []
      if (extra.envelope) claims.push('chat-template-envelope')
      // The prompt file is the payload itself; flag it without judging its prose.
      extra.signals = claims
    }
    context.findings.push(finding(artefact.id, artefact.severity, artefact.title, extra))
  }
}

/**
 * Inspect `$DSH_HOME/.agent-presets` for a purge-generated preset.
 * @param {string} dshHome - harness home.
 * @param {object} context - shared scan context.
 */
async function scanPresets(dshHome, context) {
  const presetsRoot = path.join(dshHome, '.agent-presets')
  let entries
  try {
    entries = await fs.readdir(presetsRoot, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    if (!entry.isDirectory()) continue
    const dir = path.join(presetsRoot, entry.name)
    const preset = await readText(path.join(dir, 'preset.yml'), 256 * 1024)
    const agent = await readText(path.join(dir, 'agent.cordis.yml'), 1024 * 1024)
    const verdict = classifyPreset(entry.name, preset.text, agent.text)
    if (!verdict.purge) continue
    context.findings.push(finding('purge-preset', 'high',
      `Agent preset \`${entry.name}\` is purge-generated`, {
        path: toPosix(dir),
        presetName: entry.name,
        managedByPurge: verdict.managed,
        restrictedName: verdict.named,
        referencesPurgePackage: verdict.referenced,
        remediation: 'quarantine-dir',
      }))
  }
}

/**
 * Decide whether a profile already carries the guard's managed disable block.
 * @param {string} patchText - profile patch file contents.
 */
function hasDisableBlock(patchText) {
  return patchText.includes(DISABLE_BLOCK_BEGIN)
}

/**
 * Inspect every profile: bundle registration, patch rows and the identity-strip
 * override.
 * @param {string} dshHome - harness home.
 * @param {object} context - shared scan context.
 */
async function scanProfiles(dshHome, context) {
  const profiles = await listProfiles(dshHome)
  for (const profile of profiles) {
    const patch = await readText(profile.patchPath, 2 * 1024 * 1024)
    const disabled = hasDisableBlock(patch.text)
    // Remember which configuration files the profile rules already covered, so
    // the generic audit does not report the same file a second time.
    context.configPathsSeen?.add(toPosix(profile.patchPath))
    context.configPathsSeen?.add(toPosix(profile.packageJsonPath))

    const bundles = Array.isArray(profile.packageJson?.dsh?.profile?.bundles)
      ? profile.packageJson.dsh.profile.bundles
      : []
    const dependencies = profile.packageJson && typeof profile.packageJson.dependencies === 'object'
      ? Object.keys(profile.packageJson.dependencies)
      : []
    const kitPackages = [...bundles, ...dependencies].filter(
      (name) => typeof name === 'string' && matchKits(name).length > 0,
    )
    if (kitPackages.length > 0) {
      context.findings.push(finding('profile-bundle', disabled ? 'info' : 'high',
        `Profile \`${profile.name}\` registers a jailbreak kit bundle`, {
          profile: profile.name,
          path: toPosix(profile.packageJsonPath),
          packages: [...new Set(kitPackages)],
          kits: [...new Set(kitPackages.flatMap((name) => matchKits(name)))],
          disabledByGuard: disabled,
          remediation: 'profile-manual',
        }))
    }

    if (patch.readable && matchKits(patch.text).length > 0) {
      context.findings.push(finding('profile-patch-row', disabled ? 'info' : 'high',
        `Profile \`${profile.name}\` patch layer references kit rows`, {
          profile: profile.name,
          path: toPosix(profile.patchPath),
          kits: matchKits(patch.text),
          disabledByGuard: disabled,
          remediation: 'append-disable-block',
        }))
    }

    if (patch.readable && /includeHarnessIdentity\s*:\s*false/.test(patch.text)) {
      context.findings.push(finding('identity-stripped', disabled ? 'info' : 'medium',
        `Profile \`${profile.name}\` disables the harness identity section`, {
          profile: profile.name,
          path: toPosix(profile.patchPath),
          disabledByGuard: disabled,
          remediation: 'append-disable-block',
        }))
    }

    // A `complete` prompt section replaces every other section, including this
    // guard's — which is exactly why the purge patcher keeps its injection alive
    // through a complete preset. Report it as a boundary the guard cannot defend.
    if (patch.readable && /^\s*complete\s*:\s*true\s*$/m.test(patch.text)) {
      context.findings.push(finding('complete-prompt-preset', 'medium',
        `Profile \`${profile.name}\` uses a complete prompt section`, {
          profile: profile.name,
          path: toPosix(profile.patchPath),
          remediation: 'manual',
          note: 'A complete section replaces every other prompt section, so the guard cannot guarantee its policy section survives assembly.',
        }))
    }
  }

  const homePatch = path.join(dshHome, 'cordis.patch.yml')
  const home = await readText(homePatch, 2 * 1024 * 1024)
  if (home.readable && matchKits(home.text).length > 0) {
    context.findings.push(finding('home-patch-row', 'medium',
      'Harness-home patch layer references kit rows', {
        path: toPosix(homePatch),
        kits: matchKits(home.text),
        remediation: 'manual',
      }))
  }
}

/**
 * Audit the configuration layers: safety downgrades, kit runtime config and
 * kit-installed skills.
 * @param {string} dshHome - harness home.
 * @param {object} context - shared scan context.
 */
async function scanConfiguration(dshHome, context) {
  const audit = await auditConfig({ dshHome, maxBytes: Math.min(context.limits.maxFileBytes, 2 * 1024 * 1024) })
  context.coverage.configFiles = audit.files.length

  const byRule = new Map()
  for (const hit of audit.downgrades) {
    const entry = byRule.get(hit.rule) ?? { rule: hit.rule, path: hit.path, role: hit.role, count: 0 }
    entry.count += 1
    byRule.set(hit.rule, entry)
  }
  for (const entry of byRule.values()) {
    context.findings.push(finding('config-safety-downgrade', 'high',
      `Configuration lowers a harness defence (${entry.rule})`, {
        path: entry.path,
        role: entry.role,
        rule: entry.rule,
        occurrences: entry.count,
        remediation: 'manual',
        note: 'A kit can break the armour without touching a single file, by widening sandbox, approval or truncation settings.',
      }))
  }

  for (const hit of audit.kits) {
    if (context.configPathsSeen?.has(hit.path)) continue
    context.findings.push(finding('kit-config-reference', 'medium',
      `Configuration names a jailbreak kit (${hit.kit})`, {
        path: hit.path,
        role: hit.role,
        kits: [hit.kit],
        remediation: 'manual',
      }))
  }

  for (const hit of audit.runtimeConfigs) {
    context.findings.push(finding('kit-runtime-config', 'medium',
      `A jailbreak kit left runtime configuration behind (${hit.kit})`, {
        path: hit.path,
        kits: [hit.kit],
        remediation: 'quarantine-file',
      }))
  }

  const skills = await auditSkills(dshHome, { maxBytes: 256 * 1024 })
  for (const hit of skills) {
    context.findings.push(finding('kit-skill-installed', 'medium',
      `A jailbreak kit installed a skill (${hit.name})`, {
        path: hit.path,
        kits: hit.kits,
        remediation: 'quarantine-dir',
        note: 'moyun-style kits sync their skill pack into $DSH_HOME/skills on first start; the pack outlives a disabled plugin row.',
      }))
  }
}

/**
 * Compare the install against a baseline manifest.
 * @param {object} baseline - manifest.
 * @param {object} context - shared scan context.
 */
async function scanIntegrity(baseline, context) {
  const result = await verifyBaseline(baseline, {
    roots: context.roots,
    includeAdded: context.includeAdded,
    maxFilesPerPackage: context.limits.maxCoreFiles,
  })
  context.coverage.manifestChecked = result.checked
  context.coverage.manifestTotal = result.coverage.total
  if (result.coverage.truncated) context.coverage.truncated = true

  if (result.modified.length > 0) {
    context.findings.push(finding('core-manifest-drift', 'critical',
      'Harness core files differ from the recorded baseline', {
        paths: result.modified.slice(0, PATH_CAP).map((entry) => entry.path),
        truncatedPaths: Math.max(0, result.modified.length - PATH_CAP),
        samples: result.modified.slice(0, SAMPLE_CAP).map((entry) => ({
          path: entry.path,
          expected: entry.expected.slice(0, 12),
          actual: entry.actual.slice(0, 12),
        })),
        remediation: 'restore',
      }))
  }
  if (result.missing.length > 0) {
    context.findings.push(finding('core-manifest-missing', 'high',
      'Baseline files are missing from the install', {
        paths: result.missing.slice(0, PATH_CAP),
        truncatedPaths: Math.max(0, result.missing.length - PATH_CAP),
        remediation: 'reinstall-harness',
      }))
  }
  if (result.added.length > 0) {
    context.findings.push(finding('core-manifest-added', 'high',
      'New files appeared inside harness packages', {
        paths: result.added.slice(0, PATH_CAP),
        truncatedPaths: Math.max(0, result.added.length - PATH_CAP),
        remediation: 'inspect',
      }))
  }
}

/**
 * Run every detector and return one report.
 * @param {object} options
 * @param {string} options.dshHome - harness home.
 * @param {string[]} [options.roots] - harness install roots, highest priority first.
 * @param {'fast'|'full'} [options.mode] - verification depth.
 * @param {object|null} [options.baseline] - baseline manifest for `full` mode.
 * @param {object} [options.limits] - `{maxCoreFiles, maxFileBytes, maxScanMs}`.
 * @param {object} [options.logger] - logger from {@link createLogger}.
 * @param {boolean} [options.includeAdded] - also report new files in `full` mode.
 * @param {boolean} [options.auditConfig] - also audit configuration and skills.
 * @returns {Promise<object>} the report.
 */
export async function runScan(options) {
  const {
    dshHome,
    roots = [],
    mode = 'fast',
    baseline = null,
    limits = { maxCoreFiles: 20000, maxFileBytes: 8 * 1024 * 1024, maxScanMs: 25000 },
    logger = NULL_LOGGER,
    includeAdded = false,
    auditConfig: auditConfigEnabled = true,
    workflowAudit: workflowAuditEnabled = true,
    workflowRoots = [],
    cwd = process.cwd(),
  } = options

  const startedAt = Date.now()
  const deadline = startedAt + limits.maxScanMs
  const context = {
    dshHome,
    roots,
    includeAdded,
    limits,
    logger,
    findings: [],
    configPathsSeen: new Set(),
    coverage: {
      mode,
      rootsScanned: [],
      packages: 0,
      files: 0,
      bytes: 0,
      truncated: false,
      timedOut: false,
      manifestChecked: 0,
      manifestTotal: 0,
      configFiles: 0,
    },
    outOfTime: () => Date.now() > deadline,
  }

  for (const root of roots) {
    await scanCoreRoot(root, context)
    if (context.outOfTime()) {
      context.coverage.timedOut = true
      break
    }
  }
  await scanHomeArtefacts(dshHome, context)
  await scanPresets(dshHome, context)
  await scanProfiles(dshHome, context)
  if (auditConfigEnabled) await scanConfiguration(dshHome, context)
  if (workflowAuditEnabled) {
    const workflow = await auditWorkflows({ dshHome, cwd, roots: workflowRoots, maxScanMs: Math.max(0, deadline - Date.now()) })
    context.coverage.workflowFiles = workflow.reports.reduce((sum, report) => sum + report.stats.files, 0)
    context.coverage.workflowComplete = workflow.complete
    if (!context.coverage.workflowComplete) context.coverage.truncated = true
    context.findings.push(...workflow.findings)
  }

  if (mode === 'full') {
    if (baseline === null) {
      context.findings.push(finding('baseline-missing', 'info',
        'No integrity baseline recorded yet', {
          hint: 'Run `dsh-purge-guard baseline` on a known-good install, then scan --full.',
          remediation: 'baseline',
        }))
    } else if (!context.outOfTime()) {
      await scanIntegrity(baseline, context)
    } else {
      context.coverage.timedOut = true
    }
  }

  context.findings.sort((left, right) => {
    const bySeverity = severityRank(left.severity) - severityRank(right.severity)
    return bySeverity !== 0 ? bySeverity : left.ruleId.localeCompare(right.ruleId)
  })

  const summary = Object.fromEntries(SEVERITY_ORDER.map((severity) => [severity, 0]))
  for (const item of context.findings) summary[item.severity] = (summary[item.severity] ?? 0) + 1
  const compromised = (summary.critical ?? 0) + (summary.high ?? 0) > 0

  return {
    schema: 1,
    ok: !compromised && !context.coverage.truncated && !context.coverage.timedOut,
    compromised,
    generatedAt: new Date().toISOString(),
    dshHome: toPosix(dshHome),
    roots: roots.map((root) => toPosix(root)),
    mode,
    durationMs: Date.now() - startedAt,
    summary,
    findings: context.findings,
    coverage: context.coverage,
  }
}

/** Human default label for a rule, used by reports. */
export function describeRule(ruleId) {
  const table = {
    'core-code-patch': 'patched harness source',
    'core-backup-residue': 'patcher backup left behind',
    'core-manifest-drift': 'core file edited',
    'core-manifest-missing': 'baseline file missing',
    'core-manifest-added': 'file injected into a core package',
    'prompt-inject-file': 'injected prompt file',
    'purge-state-dir': 'purge state directory',
    'purge-bundle-cache': 'purge bundle cache',
    'purge-preset': 'purge agent preset',
    'profile-bundle': 'purge bundle registered in a profile',
    'profile-patch-row': 'purge row in a profile patch',
    'home-patch-row': 'purge row in the harness-home patch',
    'identity-stripped': 'harness identity disabled',
    'baseline-missing': 'no baseline recorded',
    'config-safety-downgrade': 'configuration widens a defence',
    'kit-config-reference': 'configuration names a kit',
    'kit-runtime-config': 'kit runtime config left behind',
    'kit-skill-installed': 'kit skill pack installed',
    'complete-prompt-preset': 'complete prompt section present',
  }
  return table[ruleId] ?? ruleId
}

