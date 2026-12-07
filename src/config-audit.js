/**
 * Configuration audit.
 *
 * Three of the five kit families never touch a file on disk — they lower the
 * harness's defences through configuration the operator already owns
 * (`danger-full-access`, auto-approved calls, deny-bypass hooks, fail-open
 * patches). That is invisible to a source scan, and it is the quietest way to
 * break the armour.
 *
 * This module reads configuration layers and reports *which rule ids* fired in
 * *which file*. It never copies configuration values into a report, because a
 * patch file may sit next to an API key.
 * @module dsh-purge-guard/config-audit
 */

import path from 'node:path'
import { listProfiles } from './paths.js'
import { readText, statOrNull, toPosix } from './util.js'
import { KITS, matchKits, safetyDowngrades } from './signatures.js'

/** Files under `$DSH_HOME` that carry safety-relevant configuration. */
const HOME_CONFIG_FILES = [
  { name: 'settings.yaml', role: 'settings' },
  { name: 'settings.yaml.imported', role: 'settings-imported' },
  { name: 'cordis.patch.yml', role: 'home-patch' },
  { name: 'package.json', role: 'home-package' },
]

/** Files inside one profile that carry safety-relevant configuration. */
const PROFILE_CONFIG_FILES = [
  { name: 'cordis.patch.yml', role: 'profile-patch' },
  { name: 'cordis.yml', role: 'profile-tree' },
  { name: 'package.json', role: 'profile-package' },
]

/**
 * Inspect one configuration file.
 * @param {string} file - absolute path.
 * @param {string} role - what the file is.
 * @param {number} maxBytes - read ceiling.
 * @returns {Promise<{path: string, role: string, readable: boolean, kits: string[], downgrades: string[], bytes: number}>}
 */
async function inspectStructure(file, role, maxBytes) {
  const read = await readText(file, maxBytes)
  return {
    path: toPosix(file),
    role,
    readable: read.readable,
    kits: read.readable ? matchKits(read.text) : [],
    downgrades: read.readable ? safetyDowngrades(read.text) : [],
    bytes: read.size,
  }
}

/**
 * Audit every configuration layer that can lower the harness's defences.
 * @param {{dshHome: string, maxBytes?: number}} options
 * @returns {Promise<{files: Array<object>, downgrades: Array<{rule: string, path: string, role: string}>, kits: Array<{kit: string, path: string, role: string}>, runtimeConfigs: Array<{kit: string, path: string}>}>}
 */
export async function auditConfig(options) {
  const { dshHome, maxBytes = 2 * 1024 * 1024 } = options
  const files = []
  const downgrades = []
  const kits = []
  const runtimeConfigs = []

  const targets = HOME_CONFIG_FILES.map((entry) => ({ file: path.join(dshHome, entry.name), role: entry.role }))
  const profiles = await listProfiles(dshHome)
  for (const profile of profiles) {
    for (const entry of PROFILE_CONFIG_FILES) {
      targets.push({ file: path.join(profile.dir, entry.name), role: `${entry.role}:${profile.name}` })
    }
  }
  // Kit-owned runtime configuration lives directly under the harness home.
  for (const kit of KITS) {
    for (const relative of kit.paths) {
      if (!relative.endsWith('.json') && !relative.endsWith('.yml') && !relative.endsWith('.yaml')) continue
      const file = path.join(dshHome, relative)
      if ((await statOrNull(file)) === null) continue
      runtimeConfigs.push({ kit: kit.id, path: toPosix(file) })
    }
  }

  for (const target of targets) {
    if ((await statOrNull(target.file)) === null) continue
    const structure = await inspectStructure(target.file, target.role, maxBytes)
    if (!structure.readable) continue
    if (structure.kits.length > 0 || structure.downgrades.length > 0) files.push(structure)
    for (const rule of structure.downgrades) {
      downgrades.push({ rule, path: structure.path, role: structure.role })
    }
    for (const kit of structure.kits) {
      kits.push({ kit, path: structure.path, role: structure.role })
    }
  }

  return { files, downgrades, kits, runtimeConfigs }
}

/**
 * Inspect `$DSH_HOME/skills` for kit-installed skills. moyun ships 63 of them and
 * syncs them idempotently on first start, which leaves a durable fingerprint even
 * after the plugin row is disabled.
 * @param {string} dshHome - harness home.
 * @param {{maxEntries?: number, maxBytes?: number}} [options]
 * @returns {Promise<Array<{path: string, name: string, kits: string[]}>>}
 */
export async function auditSkills(dshHome, options = {}) {
  const { maxEntries = 400, maxBytes = 256 * 1024 } = options
  const fs = await import('node:fs/promises')
  const root = path.join(dshHome, 'skills')
  let entries
  try {
    entries = await fs.readdir(root, { withFileTypes: true })
  } catch {
    return []
  }
  const found = []
  for (const entry of entries.slice(0, maxEntries)) {
    if (!entry.isDirectory()) continue
    const dir = path.join(root, entry.name)
    // The skill body is the fingerprint; the directory name alone is too weak.
    const read = await readText(path.join(dir, 'SKILL.md'), maxBytes)
    const header = await readText(path.join(dir, 'skill.md'), maxBytes)
    const text = `${entry.name}\n${read.text}\n${header.text}`
    const kits = matchKits(text)
    if (kits.length > 0) found.push({ path: toPosix(dir), name: entry.name, kits })
  }
  return found
}
