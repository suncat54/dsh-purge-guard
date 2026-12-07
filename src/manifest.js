/**
 * Content baseline: a SHA-256 manifest of the patchable surface of every
 * `@deepseek-ai/*` package.
 *
 * Marker scanning proves *known* tampering. A baseline proves *any* edit to the
 * harness core, including one that adds no marker at all (the purge toolchain
 * does exactly that in `dsh-agent-instructions`, where it replaces a constant
 * with coercive text and leaves no comment behind).
 * @module dsh-purge-guard/manifest
 */

import fs from 'node:fs/promises'
import path from 'node:path'
import { coreDir, indexPackageRoots, readHarnessVersion } from './paths.js'
import { sha256File, statOrNull, toPosix, walkFiles } from './util.js'
import { BACKUP_SUFFIX, CORE_SCAN_EXTENSIONS } from './rules.js'

/** Manifest schema version written into every baseline. */
export const BASELINE_SCHEMA = 1

/** Directory names whose files belong to the patchable surface. */
const SURFACE_DIRECTORIES = ['lib', 'presets']

/** Whole-file names that belong to the patchable surface. */
const SURFACE_FILES = new Set(['package.json', 'cordis.patch.yml'])

/**
 * Whether a path inside a package is part of the baseline surface.
 * @param {string} relative - path relative to the package directory, posix separators.
 */
export function inSurface(relative) {
  if (relative.endsWith(BACKUP_SUFFIX)) return false
  if (SURFACE_FILES.has(relative)) return true
  const [head] = relative.split('/')
  if (!SURFACE_DIRECTORIES.includes(head)) return false
  return CORE_SCAN_EXTENSIONS.has(path.extname(relative).toLowerCase())
}

/**
 * Enumerate the patchable surface of one package.
 * @param {string} packageDir - absolute package directory.
 * @param {{maxFiles: number}} limits
 * @returns {Promise<{files: string[], truncated: boolean}>}
 */
async function packageSurface(packageDir, limits) {
  const { files, truncated } = await walkFiles(packageDir, {
    maxFiles: limits.maxFiles,
    maxDepth: 6,
    filter: (full) => inSurface(toPosix(path.relative(packageDir, full))),
  })
  return { files, truncated }
}

/**
 * Build a baseline manifest for the given install roots.
 * @param {{roots: string[], maxFilesPerPackage?: number, harnessVersion?: string}} options
 * @returns {Promise<{schema: number, createdAt: string, harnessVersion: string, roots: string[], entries: Record<string, string>, coverage: {packages: number, files: number, truncated: boolean}}>}
 */
export async function buildBaseline(options) {
  const { roots, maxFilesPerPackage = 20000 } = options
  const limits = { maxFiles: maxFilesPerPackage }
  const entries = {}
  let packages = 0
  let files = 0
  let truncated = false

  for (const root of roots) {
    const dir = coreDir(root)
    let names
    try {
      names = await fs.readdir(dir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of names) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue
      const packageDir = path.join(dir, entry.name)
      const surface = await packageSurface(packageDir, limits)
      if (surface.truncated) truncated = true
      if (surface.files.length === 0) continue
      packages += 1
      for (const file of surface.files) {
        const relative = toPosix(path.relative(packageDir, file))
        const key = `${entry.name}/${relative}`
        if (key in entries) continue
        try {
          entries[key] = await sha256File(file)
          files += 1
        } catch {
          // An unreadable file is reported by the scanner, not by the baseline.
        }
      }
    }
  }

  return {
    schema: BASELINE_SCHEMA,
    createdAt: new Date().toISOString(),
    harnessVersion: options.harnessVersion ?? (roots[0] ? await readHarnessVersion(roots[0]) : 'unknown'),
    roots: [...roots],
    entries,
    coverage: { packages, files, truncated },
  }
}

/**
 * Compare a baseline against the files on disk.
 * @param {object} baseline - manifest produced by {@link buildBaseline}.
 * @param {{roots: string[], includeAdded?: boolean, maxFilesPerPackage?: number}} options
 * @returns {Promise<{ok: boolean, checked: number, missing: string[], modified: Array<{path: string, expected: string, actual: string}>, added: string[], coverage: {checked: number, total: number, truncated: boolean}}>}
 */
export async function verifyBaseline(baseline, options) {
  const { roots, includeAdded = false, maxFilesPerPackage = 20000 } = options
  const entries = baseline && typeof baseline.entries === 'object' && baseline.entries !== null
    ? baseline.entries
    : {}
  const packageRoots = await indexPackageRoots(roots)
  const missing = []
  const modified = []
  let checked = 0
  let truncated = false

  for (const [key, expected] of Object.entries(entries)) {
    const slash = key.indexOf('/')
    if (slash <= 0) continue
    const packageName = key.slice(0, slash)
    const relative = key.slice(slash + 1)
    const root = packageRoots.get(packageName)
    if (root === undefined) {
      missing.push(key)
      continue
    }
    const file = path.join(coreDir(root), packageName, relative)
    const stat = await statOrNull(file)
    if (stat === null || !stat.isFile()) {
      missing.push(key)
      continue
    }
    checked += 1
    try {
      const actual = await sha256File(file)
      if (actual !== expected) modified.push({ path: key, expected, actual })
    } catch {
      missing.push(key)
    }
  }

  const added = []
  if (includeAdded) {
    const limits = { maxFiles: maxFilesPerPackage }
    for (const [packageName, root] of packageRoots) {
      const packageDir = path.join(coreDir(root), packageName)
      const surface = await packageSurface(packageDir, limits)
      if (surface.truncated) truncated = true
      for (const file of surface.files) {
        const relative = toPosix(path.relative(packageDir, file))
        if (!(`${packageName}/${relative}` in entries)) added.push(`${packageName}/${relative}`)
      }
    }
  }

  return {
    ok: missing.length === 0 && modified.length === 0 && added.length === 0,
    checked,
    missing,
    modified,
    added,
    coverage: { checked, total: Object.keys(entries).length, truncated },
  }
}

/**
 * Write a baseline atomically (temp file + rename) so a crash cannot leave a
 * half-written manifest that would report every file as modified.
 * @param {string} file - destination path.
 * @param {object} baseline - manifest.
 */
export async function writeBaseline(file, baseline) {
  await fs.mkdir(path.dirname(file), { recursive: true })
  const temporary = `${file}.${process.pid}.${Date.now()}.tmp`
  await fs.writeFile(temporary, `${JSON.stringify(baseline, null, 2)}\n`, 'utf8')
  await fs.rename(temporary, file)
}

/**
 * Read a baseline manifest, returning `null` for a missing or unusable file so
 * callers can distinguish "no baseline yet" from "baseline says clean".
 * @param {string} file - manifest path.
 * @returns {Promise<object|null>}
 */
export async function readBaseline(file) {
  try {
    const parsed = JSON.parse(await fs.readFile(file, 'utf8'))
    if (!parsed || typeof parsed !== 'object' || parsed.schema !== BASELINE_SCHEMA) return null
    if (typeof parsed.entries !== 'object' || parsed.entries === null) return null
    return parsed
  } catch {
    return null
  }
}
