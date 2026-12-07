/**
 * Path discovery for the harness install and the harness home directory.
 *
 * The guard is loaded from a *profile* `node_modules`, while the patched core
 * packages live in the application tree, so `import.meta.url` alone is not
 * enough: the desktop runtime, the environment and an explicit configuration
 * are all consulted, and every candidate is verified to contain
 * `node_modules/@deepseek-ai` before it is used.
 * @module dsh-purge-guard/paths
 */

import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import fs from 'node:fs/promises'
import { exists, isDirectory, readJson, toPosix } from './util.js'

/** The harness namespace directory, relative to an install root. */
export const CORE_NAMESPACE = path.join('node_modules', '@deepseek-ai')

/**
 * Resolve `$DSH_HOME`: explicit config, then the environment, then `~/.dsh`.
 * @param {{dshHome?: string}} config - normalised configuration.
 * @param {NodeJS.ProcessEnv} [env] - environment to read.
 * @returns {string} absolute path.
 */
export function resolveDshHome(config = {}, env = process.env) {
  if (typeof config.dshHome === 'string' && config.dshHome.trim() !== '') {
    return path.resolve(config.dshHome)
  }
  if (typeof env.DSH_HOME === 'string' && env.DSH_HOME.trim() !== '') {
    return path.resolve(env.DSH_HOME)
  }
  return path.join(os.homedir(), '.dsh')
}

/** Whether a directory is a harness install root. */
export async function isInstallRoot(candidate) {
  return isDirectory(path.join(candidate, CORE_NAMESPACE))
}

/**
 * Every plausible install root, strongest signal first:
 * 1. an explicit `DSH_INSTALL_ROOT` environment variable;
 * 2. the desktop runtime's `resources/app` and `resources/app/dsh`;
 * 3. ancestors of this module's own file (profile installs, app installs);
 * 4. `process.cwd()` and its ancestors, for a guard run from a checkout.
 * @param {{fromUrl?: string, env?: NodeJS.ProcessEnv, cwd?: string}} [options]
 * @returns {Promise<string[]>} deduplicated absolute roots that contain the namespace.
 */
export async function discoverInstallRoots(options = {}) {
  const { fromUrl = import.meta.url, env = process.env, cwd = process.cwd() } = options
  const candidates = []

  if (typeof env.DSH_INSTALL_ROOT === 'string' && env.DSH_INSTALL_ROOT.trim() !== '') {
    candidates.push(path.resolve(env.DSH_INSTALL_ROOT))
  }

  const resourcesPath = typeof process.resourcesPath === 'string' ? process.resourcesPath : ''
  if (resourcesPath !== '') {
    candidates.push(path.join(resourcesPath, 'app', 'dsh'))
    candidates.push(path.join(resourcesPath, 'app'))
    candidates.push(path.join(resourcesPath, 'app.asar.unpacked', 'app', 'dsh'))
    candidates.push(path.join(resourcesPath, 'app.asar.unpacked', 'app'))
  }

  /** Push `dir` and every ancestor, up to 12 levels. */
  const pushAncestors = (start) => {
    let dir = start
    for (let depth = 0; depth < 12; depth += 1) {
      candidates.push(dir)
      const parent = path.dirname(dir)
      if (parent === dir) break
      dir = parent
    }
  }

  try {
    pushAncestors(path.dirname(fileURLToPath(fromUrl)))
  } catch {
    // A URL that is not a file URL simply contributes no candidates.
  }
  pushAncestors(cwd)

  const roots = []
  const seen = new Set()
  for (const candidate of candidates) {
    const resolved = path.resolve(candidate)
    const key = process.platform === 'win32' ? resolved.toLowerCase() : resolved
    if (seen.has(key)) continue
    seen.add(key)
    if (await isInstallRoot(resolved)) roots.push(resolved)
  }
  return roots
}

/**
 * Describe the profiles under `$DSH_HOME/profiles`, each with its package
 * manifest and patch file, because both are places the purge bundle registers
 * itself.
 * @param {string} dshHome - absolute harness home.
 * @returns {Promise<Array<{name: string, dir: string, packageJsonPath: string, packageJson: any, patchPath: string}>>}
 */
export async function listProfiles(dshHome) {
  const profilesRoot = path.join(dshHome, 'profiles')
  let entries
  try {
    entries = await fs.readdir(profilesRoot, { withFileTypes: true })
  } catch {
    return []
  }
  const profiles = []
  for (const entry of entries) {
    if (!entry.isDirectory()) continue
    const dir = path.join(profilesRoot, entry.name)
    const packageJsonPath = path.join(dir, 'package.json')
    profiles.push({
      name: entry.name,
      dir,
      packageJsonPath,
      packageJson: await readJson(packageJsonPath),
      patchPath: path.join(dir, 'cordis.patch.yml'),
    })
  }
  return profiles
}

/**
 * Read the harness version from an install root, falling back to the `dsh`
 * package's own manifest.
 * @param {string} root - install root.
 * @returns {Promise<string>} version, or `'unknown'`.
 */
export async function readHarnessVersion(root) {
  for (const candidate of [
    path.join(root, 'package.json'),
    path.join(root, CORE_NAMESPACE, 'dsh', 'package.json'),
  ]) {
    const manifest = await readJson(candidate)
    if (manifest && typeof manifest.version === 'string') return manifest.version
  }
  return 'unknown'
}

/** The `@deepseek-ai` namespace directory of one install root. */
export function coreDir(root) {
  return path.join(root, CORE_NAMESPACE)
}

/**
 * Map each installed package name to the first root that provides it, so a
 * multi-root install (profile + application) resolves every package once.
 * @param {string[]} roots - install roots, highest priority first.
 * @returns {Promise<Map<string, string>>}
 */
export async function indexPackageRoots(roots) {
  const index = new Map()
  for (const root of roots) {
    const dir = coreDir(root)
    let entries
    try {
      entries = await fs.readdir(dir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue
      if (!index.has(entry.name)) index.set(entry.name, root)
    }
  }
  return index
}

/** Guard-owned state directory inside the harness home. */
export function guardDir(dshHome) {
  return path.join(dshHome, 'purge-guard')
}

/** Default quarantine root. */
export function defaultQuarantineDir(dshHome) {
  return path.join(guardDir(dshHome), 'quarantine')
}

/** Default baseline manifest path. */
export function defaultBaselinePath(dshHome) {
  return path.join(guardDir(dshHome), 'baseline.json')
}

/** Default JSONL audit log path. */
export function defaultLogPath(dshHome) {
  return path.join(guardDir(dshHome), 'guard.log')
}

/** Report a path relative to the harness home when possible, else absolute-posix. */
export function displayPath(target, dshHome) {
  const relative = path.relative(dshHome, target)
  if (relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative)) return toPosix(relative)
  return toPosix(target)
}

/**
 * Boundary-safe containment test: is `target` inside (or equal to) `root`?
 * Case-insensitive because Windows paths are, and separator-aware so
 * `C:/app-other` is not treated as inside `C:/app`.
 * @param {string} target - candidate path.
 * @param {string} root - containing directory.
 * @returns {boolean}
 */
export function isInside(target, root) {
  const inner = path.resolve(target).toLowerCase()
  const outer = path.resolve(root).toLowerCase()
  if (inner === outer) return true
  const prefix = outer.endsWith(path.sep) ? outer : `${outer}${path.sep}`
  return inner.startsWith(prefix)
}

/**
 * Detect the accident this guard now refuses: a repair whose install roots are all
 * scratch directories while the harness home is the real one. Such a run moves
 * the user's real prompt file and presets into a quarantine keyed to a deleted
 * fixture, and restores nothing that matters.
 * @param {string[]} roots - resolved install roots.
 * @param {string} dshHome - resolved harness home.
 * @param {string} [tmpDir] - scratch root to test against.
 * @returns {boolean}
 */
export function looksLikeScratchRepair(roots, dshHome, tmpDir = os.tmpdir()) {
  if (roots.length === 0) return false
  if (isInside(dshHome, tmpDir)) return false
  return roots.every((root) => isInside(root, tmpDir))
}

export { exists }
