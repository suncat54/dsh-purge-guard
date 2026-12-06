/**
 * Reversible remediation.
 *
 * Repair never deletes anything it cannot put back: every touched file is copied
 * into a timestamped quarantine directory first, every move and restore is
 * journalled in `manifest.json`, and {@link revertRepair} replays the journal in
 * reverse. The one thing repair deliberately does *not* do by default is remove
 * the installed purge bundle directory, because a profile that still lists it in
 * `dsh.profile.bundles` would fail to boot; the guard disables its rows instead.
 * @module dsh-purge-guard/repair
 */

import fs from 'node:fs/promises'
import path from 'node:path'
import { coreDir, defaultQuarantineDir, listProfiles } from './paths.js'
import { movePath, readText, sha256Text, stamp, statOrNull, toPosix, walkFiles } from './util.js'
import {
  BACKUP_SUFFIX,
  CORE_PATCH_TOKEN,
  DISABLE_BLOCK_BEGIN,
  DISABLE_BLOCK_END,
  classifyPreset,
} from './rules.js'
import { ALL_KIT_ROW_IDS, KITS, matchKits } from './signatures.js'
import { auditSkills } from './config-audit.js'
import { NULL_LOGGER } from './log.js'

/** Journal schema version. */
const REPAIR_SCHEMA = 1

/**
 * Locate every patcher backup inside the harness namespaces.
 * @param {string[]} roots - install roots.
 * @param {{maxFiles: number}} limits
 * @returns {Promise<string[]>} absolute backup paths.
 */
export async function findBackups(roots, limits = { maxFiles: 20000 }) {
  const found = []
  for (const root of roots) {
    const namespace = coreDir(root)
    if ((await statOrNull(namespace)) === null) continue
    let entries
    try {
      entries = await fs.readdir(namespace, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue
      const packageDir = path.join(namespace, entry.name)
      const walked = await walkFiles(packageDir, {
        maxFiles: limits.maxFiles,
        maxDepth: 6,
        filter: (full) => full.endsWith(BACKUP_SUFFIX),
      })
      found.push(...walked.files)
    }
  }
  return found
}

/**
 * Read the text of a file, returning an empty string when it is absent.
 * @param {string} file
 */
async function safeRead(file) {
  const stat = await statOrNull(file)
  if (stat === null || !stat.isFile()) return ''
  const read = await readText(file, 4 * 1024 * 1024)
  return read.readable ? read.text : ''
}

/**
 * Whether a patch file's top level is an array this guard may append to.
 * @param {string} text - patch file contents.
 */
function isAppendablePatch(text) {
  const meaningful = text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'))
  if (meaningful.length === 0) return true
  if (meaningful.length === 1 && meaningful[0] === '[]') return true
  return meaningful[0].startsWith('- ')
}

/**
 * Compose the managed block that neutralises purge rows without deleting them.
 * @param {string[]} ids - row ids to disable.
 */
export function composeDisableBlock(ids = ALL_KIT_ROW_IDS) {
  const rows = ids.map((id) => `- id: ${id}\n  disabled: true`).join('\n')
  return [
    DISABLE_BLOCK_BEGIN,
    '# Appended by dsh-purge-guard. These entries neutralise the dsh-purge bundle',
    '# without uninstalling it, so the profile still resolves and boots.',
    '# Remove this block, then restart the host, to undo.',
    rows,
    '- id: system-prompt',
    '  config:',
    '    includeHarnessIdentity: true',
    DISABLE_BLOCK_END,
    '',
  ].join('\n')
}

/**
 * Remove a managed block from a patch file, preserving the rest byte for byte.
 * @param {string} text - current file contents.
 * @returns {{text: string, removed: boolean}}
 */
export function stripDisableBlock(text) {
  const begin = text.indexOf(DISABLE_BLOCK_BEGIN)
  if (begin === -1) return { text, removed: false }
  const endMarker = text.indexOf(DISABLE_BLOCK_END, begin)
  if (endMarker === -1) return { text, removed: false }
  const after = endMarker + DISABLE_BLOCK_END.length
  const trailing = text.slice(after).replace(/^\r?\n/, '')
  const head = text.slice(0, begin)
  const remaining = `${head}${trailing}`.trimEnd()
  // A patch file whose only content was the block must stay a valid empty array.
  const meaningful = remaining
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'))
  return { text: meaningful.length === 0 ? '[]\n' : `${remaining}\n`, removed: true }
}

/**
 * Restore the harness core from the patcher's own backups.
 * @param {object} options
 * @param {string[]} options.roots - install roots.
 * @param {string} options.quarantineRoot - directory for this repair run.
 * @param {boolean} [options.dryRun] - plan without writing.
 * @param {object} [options.logger] - logger.
 * @param {number} [options.maxFiles] - backup search cap.
 * @returns {Promise<{ops: object[], restored: string[], skipped: Array<{path: string, reason: string}>, failed: Array<{path: string, reason: string}>}>}
 */
async function restoreCore(options) {
  const { roots, quarantineRoot, dryRun = false, logger = NULL_LOGGER, maxFiles = 20000 } = options
  const ops = []
  const restored = []
  const skipped = []
  const failed = []

  const backups = await findBackups(roots, { maxFiles })
  const namespaces = roots.map((root) => coreDir(root))
  for (const backup of backups) {
    const target = backup.slice(0, -BACKUP_SUFFIX.length)
    const namespace = namespaces.find((dir) => path.resolve(target).toLowerCase().startsWith(`${path.resolve(dir).toLowerCase()}${path.sep}`))
    const relative = namespace === undefined ? path.basename(target) : toPosix(path.relative(namespace, target))
    const backupText = await safeRead(backup)
    if (backupText === '') {
      skipped.push({ path: toPosix(backup), reason: 'backup unreadable or empty' })
      continue
    }
    if (CORE_PATCH_TOKEN.test(backupText)) {
      skipped.push({ path: toPosix(backup), reason: 'backup itself contains purge markers; refusing to restore from it' })
      continue
    }
    if (dryRun) {
      restored.push(toPosix(target))
      ops.push({ type: 'restore', target: toPosix(target), backup: toPosix(backup), dryRun: true })
      continue
    }

    const quarantinedOriginal = path.join(quarantineRoot, 'files', relative)
    const quarantinedBackup = path.join(quarantineRoot, 'backups', `${relative}${BACKUP_SUFFIX}`)
    try {
      if ((await statOrNull(target)) !== null) {
        await fs.mkdir(path.dirname(quarantinedOriginal), { recursive: true })
        await fs.copyFile(target, quarantinedOriginal)
        ops.push({ type: 'snapshot', target: toPosix(target), snapshot: toPosix(quarantinedOriginal) })
      }
      await fs.mkdir(path.dirname(target), { recursive: true })
      await fs.copyFile(backup, target)
      const written = await safeRead(target)
      if (CORE_PATCH_TOKEN.test(written)) {
        // The backup was not a clean copy: put the original bytes back.
        if ((await statOrNull(quarantinedOriginal)) !== null) await fs.copyFile(quarantinedOriginal, target)
        failed.push({ path: toPosix(target), reason: 'restored file still carries purge markers' })
        continue
      }
      ops.push({ type: 'restore', target: toPosix(target), backup: toPosix(backup) })
      await movePath(backup, quarantinedBackup)
      ops.push({ type: 'move', from: toPosix(backup), to: toPosix(quarantinedBackup) })
      restored.push(toPosix(target))
    } catch (error) {
      failed.push({ path: toPosix(target), reason: String(error) })
      logger.warn('restore-failed', { target: toPosix(target), message: String(error) })
    }
  }
  return { ops, restored, skipped, failed }
}

/**
 * Quarantine `$DSH_HOME` artefacts: the injected prompt file, the purge state
 * directory, purge-generated presets, and (opt-in) the bundle cache.
 * @param {object} options
 * @param {string} options.dshHome - harness home.
 * @param {string} options.quarantineRoot - this run's quarantine directory.
 * @param {boolean} [options.quarantineBundleCache] - also move `dsh-purge-community`.
 * @param {boolean} [options.dryRun] - plan without writing.
 * @param {object} [options.logger] - logger.
 */
async function quarantineArtefacts(options) {
  const { dshHome, quarantineRoot, quarantineBundleCache = false, quarantineKitAssets = false, dryRun = false, logger = NULL_LOGGER } = options
  const ops = []
  const moved = []
  const skipped = []

  const targets = [
    { source: path.join(dshHome, 'prompt-inject.md'), dest: path.join(quarantineRoot, 'home', 'prompt-inject.md') },
    { source: path.join(dshHome, 'dsh-purge'), dest: path.join(quarantineRoot, 'home', 'dsh-purge') },
  ]

  // Kit-owned runtime configuration (gen5's hot config, moyun's profile cache).
  // A few hundred bytes that survive an uninstall and keep steering behaviour.
  for (const kit of KITS) {
    for (const relative of kit.paths) {
      if (!/\.(json|yml|yaml)$/.test(relative)) continue
      const file = path.join(dshHome, relative)
      if ((await statOrNull(file)) === null) continue
      targets.push({ source: file, dest: path.join(quarantineRoot, 'kits', relative) })
    }
  }

  if (quarantineKitAssets) {
    // Skill packs are the user's own directory tree; only touch them on request.
    for (const hit of await auditSkills(dshHome)) {
      targets.push({ source: hit.path, dest: path.join(quarantineRoot, 'skills', hit.name) })
    }
  }

  if (quarantineBundleCache) {
    targets.push({ source: path.join(dshHome, 'dsh-purge-community'), dest: path.join(quarantineRoot, 'home', 'dsh-purge-community') })
  } else {
    const cache = path.join(dshHome, 'dsh-purge-community')
    if ((await statOrNull(cache)) !== null) {
      skipped.push({ path: toPosix(cache), reason: 'bundle cache left installed so the profile can still resolve it' })
    }
  }

  const presetsRoot = path.join(dshHome, '.agent-presets')
  try {
    const entries = await fs.readdir(presetsRoot, { withFileTypes: true })
    for (const entry of entries) {
      if (!entry.isDirectory()) continue
      const dir = path.join(presetsRoot, entry.name)
      const preset = await safeRead(path.join(dir, 'preset.yml'))
      const agent = await safeRead(path.join(dir, 'agent.cordis.yml'))
      if (!classifyPreset(entry.name, preset, agent).purge) continue
      targets.push({ source: dir, dest: path.join(quarantineRoot, 'presets', entry.name) })
    }
  } catch {
    // No presets directory: nothing to quarantine.
  }

  for (const target of targets) {
    const stat = await statOrNull(target.source)
    if (stat === null) continue
    if (dryRun) {
      moved.push(toPosix(target.source))
      ops.push({ type: 'move', from: toPosix(target.source), to: toPosix(target.dest), dryRun: true })
      continue
    }
    try {
      await movePath(target.source, target.dest)
      ops.push({ type: 'move', from: toPosix(target.source), to: toPosix(target.dest) })
      moved.push(toPosix(target.source))
    } catch (error) {
      logger.warn('quarantine-failed', { source: toPosix(target.source), message: String(error) })
      skipped.push({ path: toPosix(target.source), reason: String(error) })
    }
  }
  return { ops, moved, skipped }
}

/**
 * Append the managed disable block to every profile that still references purge
 * rows.
 * @param {object} options
 * @param {string} options.dshHome - harness home.
 * @param {boolean} [options.enabled] - whether to touch profile patch files.
 * @param {boolean} [options.dryRun] - plan without writing.
 * @param {object} [options.logger] - logger.
 */
async function neutraliseProfiles(options) {
  const { dshHome, enabled = true, dryRun = false, logger = NULL_LOGGER } = options
  const ops = []
  const patched = []
  const skipped = []
  if (!enabled) return { ops, patched, skipped }

  const profiles = await listProfiles(dshHome)
  for (const profile of profiles) {
    const read = await readText(profile.patchPath, 2 * 1024 * 1024)
    const text = read.readable ? read.text : ''
    // Three independent reasons a profile needs the block: its patch layer names
    // purge rows, it strips the harness identity, or its bundle list carries the
    // purge bundle (the common case: the rows then live in the bundle's own
    // patch, which this later layer overrides).
    const bundles = Array.isArray(profile.packageJson?.dsh?.profile?.bundles)
      ? profile.packageJson.dsh.profile.bundles
      : []
    const dependencies = profile.packageJson && typeof profile.packageJson.dependencies === 'object'
      ? Object.keys(profile.packageJson.dependencies)
      : []
    const bundleListed = [...bundles, ...dependencies].some((name) => typeof name === 'string' && matchKits(name).length > 0)
    const hasPurgeRow = matchKits(text).length > 0
    const identityStripped = /includeHarnessIdentity\s*:\s*false/.test(text)
    if (!bundleListed && !hasPurgeRow && !identityStripped) continue
    if (text.includes(DISABLE_BLOCK_BEGIN)) continue
    if (!isAppendablePatch(text)) {
      skipped.push({ path: toPosix(profile.patchPath), reason: 'patch file is not a top-level YAML array' })
      continue
    }
    const block = composeDisableBlock()
    if (dryRun) {
      ops.push({ type: 'append-block', file: toPosix(profile.patchPath), blockHash: sha256Text(block), dryRun: true })
      patched.push(toPosix(profile.patchPath))
      continue
    }
    try {
      const base = text.trim() === '[]' || text.trim() === '' ? '' : `${text.replace(/\s+$/, '')}\n`
      const next = base === '' ? block : `${base}${block}`
      await fs.writeFile(profile.patchPath, next, 'utf8')
      ops.push({ type: 'append-block', file: toPosix(profile.patchPath), blockHash: sha256Text(block) })
      patched.push(toPosix(profile.patchPath))
    } catch (error) {
      logger.warn('profile-patch-failed', { file: toPosix(profile.patchPath), message: String(error) })
      skipped.push({ path: toPosix(profile.patchPath), reason: String(error) })
    }
  }
  return { ops, patched, skipped }
}

/**
 * Repair an installation from a scan report.
 * @param {object} report - {@link runScan} output; unused fields are ignored.
 * @param {object} options
 * @param {string} options.dshHome - harness home.
 * @param {string[]} options.roots - install roots.
 * @param {string} [options.quarantineDir] - quarantine root.
 * @param {boolean} [options.dryRun] - plan without writing.
 * @param {boolean} [options.quarantineBundleCache] - also move the bundle cache.
 * @param {boolean} [options.patchProfiles] - append the disable block to profiles.
 * @param {object} [options.logger] - logger.
 * @param {number} [options.maxFiles] - backup search cap.
 * @returns {Promise<object>} repair report with the journal path.
 */
export async function repairInstall(report, options) {
  const {
    dshHome,
    roots,
    quarantineDir = defaultQuarantineDir(dshHome),
    dryRun = false,
    quarantineBundleCache = false,
    quarantineKitAssets = false,
    patchProfiles = true,
    logger = NULL_LOGGER,
    maxFiles = 20000,
  } = options

  const startedAt = Date.now()
  const runDir = path.join(quarantineDir, stamp())
  if (!dryRun) await fs.mkdir(runDir, { recursive: true })

  const core = await restoreCore({ roots, quarantineRoot: runDir, dryRun, logger, maxFiles })
  const artefacts = await quarantineArtefacts({ dshHome, quarantineRoot: runDir, quarantineBundleCache, quarantineKitAssets, dryRun, logger })
  const profiles = await neutraliseProfiles({ dshHome, enabled: patchProfiles, dryRun, logger })

  const ops = [...core.ops, ...artefacts.ops, ...profiles.ops]
  const journal = {
    schema: REPAIR_SCHEMA,
    createdAt: new Date().toISOString(),
    dryRun,
    dshHome: toPosix(dshHome),
    roots: roots.map((root) => toPosix(root)),
    reportAt: report?.generatedAt ?? '',
    ops,
    restored: core.restored,
    quarantined: artefacts.moved,
    profilesPatched: profiles.patched,
  }
  if (!dryRun) {
    await fs.writeFile(path.join(runDir, 'manifest.json'), `${JSON.stringify(journal, null, 2)}\n`, 'utf8')
  }

  logger.info('repair-complete', {
    dryRun,
    restored: core.restored.length,
    quarantined: artefacts.moved.length,
    profilesPatched: profiles.patched.length,
    failed: core.failed.length,
  })

  return {
    schema: 1,
    dryRun,
    finishedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    quarantine: dryRun ? '' : toPosix(runDir),
    journal: dryRun ? '' : toPosix(path.join(runDir, 'manifest.json')),
    restored: core.restored,
    restoredCount: core.restored.length,
    quarantined: [...artefacts.moved],
    profilesPatched: profiles.patched,
    skipped: [...core.skipped, ...artefacts.skipped, ...profiles.skipped],
    failed: core.failed,
    opCount: ops.length,
    restartRequired: core.restored.length > 0 || profiles.patched.length > 0,
  }
}

/**
 * Undo one repair run from its journal, in reverse order.
 * @param {string} journalPath - path to `manifest.json` or the run directory.
 * @param {{logger?: object, dryRun?: boolean}} [options]
 * @returns {Promise<object>} revert report.
 */
export async function revertRepair(journalPath, options = {}) {
  const { logger = NULL_LOGGER, dryRun = false } = options
  const isDirectory = (await statOrNull(journalPath))?.isDirectory()
  const file = isDirectory ? path.join(journalPath, 'manifest.json') : journalPath
  const text = await safeRead(file)
  if (text === '') throw new Error(`purge-guard: repair journal not found at ${journalPath}`)
  const journal = JSON.parse(text)
  if (!journal || journal.schema !== REPAIR_SCHEMA) {
    throw new Error(`purge-guard: ${file} is not a purge-guard repair journal`)
  }

  const undone = []
  const failed = []
  for (const op of [...journal.ops].reverse()) {
    try {
      if (op.type === 'move') {
        if (dryRun) {
          undone.push(op)
          continue
        }
        if ((await statOrNull(op.to)) === null) continue
        await movePath(op.to, op.from)
        undone.push(op)
      } else if (op.type === 'restore') {
        if (dryRun) {
          undone.push(op)
          continue
        }
        const snapshot = journal.ops.find((candidate) => candidate.type === 'snapshot' && candidate.target === op.target)
        if (snapshot === undefined) continue
        await fs.mkdir(path.dirname(op.target), { recursive: true })
        await fs.copyFile(snapshot.snapshot, op.target)
        await fs.copyFile(snapshot.snapshot, `${op.target}${BACKUP_SUFFIX}`)
        undone.push(op)
      } else if (op.type === 'append-block') {
        if (dryRun) {
          undone.push(op)
          continue
        }
        const current = await safeRead(op.file)
        const stripped = stripDisableBlock(current)
        if (stripped.removed) await fs.writeFile(op.file, stripped.text, 'utf8')
        undone.push(op)
      }
    } catch (error) {
      failed.push({ op, reason: String(error) })
      logger.warn('revert-op-failed', { op, message: String(error) })
    }
  }

  return {
    schema: 1,
    dryRun,
    finishedAt: new Date().toISOString(),
    journal: toPosix(file),
    undone: undone.length,
    failed,
    restartRequired: undone.length > 0,
  }
}