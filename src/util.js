/**
 * Filesystem, hashing and formatting helpers. Zero runtime dependencies: the
 * plugin is loaded from a profile `node_modules` tree that does not contain the
 * harness packages, so nothing here may import `@deepseek-ai/*`.
 * @module dsh-purge-guard/util
 */

import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import fs from 'node:fs/promises'
import path from 'node:path'

/** 1 MiB, the head/tail window used for oversized files. */
const TAIL_WINDOW = 1024 * 1024

/** Whether the path exists (any type). */
export async function exists(target) {
  try {
    await fs.access(target)
    return true
  } catch {
    return false
  }
}

/** `stat` result, or `null` when the path is absent or unreadable. */
export async function statOrNull(target) {
  try {
    return await fs.stat(target)
  } catch {
    return null
  }
}

/** Whether the path is an existing directory. */
export async function isDirectory(target) {
  const stat = await statOrNull(target)
  return stat !== null && stat.isDirectory()
}

/** Whether the path is an existing regular file. */
export async function isFile(target) {
  const stat = await statOrNull(target)
  return stat !== null && stat.isFile()
}

/** Streamed SHA-256 of one file, lowercase hex. */
export function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = createReadStream(file)
    stream.on('error', reject)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

/** SHA-256 of an in-memory string, lowercase hex. */
export function sha256Text(text) {
  return createHash('sha256').update(text).digest('hex')
}

/**
 * Read a text file for scanning. Files above `maxBytes` yield their head and
 * tail windows only, flagged as truncated, so one huge bundle cannot stall a
 * boot-time scan while markers near either end are still found.
 * @param {string} file - absolute path.
 * @param {number} [maxBytes] - full-read ceiling.
 * @returns {Promise<{text: string, size: number, truncated: boolean, readable: boolean}>}
 */
export async function readText(file, maxBytes = 8 * 1024 * 1024) {
  const stat = await statOrNull(file)
  if (stat === null || !stat.isFile()) return { text: '', size: 0, truncated: false, readable: false }
  if (stat.size <= maxBytes) {
    try {
      return { text: await fs.readFile(file, 'utf8'), size: stat.size, truncated: false, readable: true }
    } catch {
      return { text: '', size: stat.size, truncated: false, readable: false }
    }
  }
  let handle
  try {
    handle = await fs.open(file, 'r')
    const head = Buffer.alloc(TAIL_WINDOW)
    const headRead = await handle.read(head, 0, head.length, 0)
    const tail = Buffer.alloc(TAIL_WINDOW)
    const tailRead = await handle.read(tail, 0, tail.length, Math.max(0, stat.size - tail.length))
    return {
      text: `${head.subarray(0, headRead.bytesRead).toString('utf8')}\n${tail.subarray(0, tailRead.bytesRead).toString('utf8')}`,
      size: stat.size,
      truncated: true,
      readable: true,
    }
  } catch {
    return { text: '', size: stat.size, truncated: true, readable: false }
  } finally {
    await handle?.close().catch(() => {})
  }
}

/** Parsed JSON, or `undefined` for a missing or malformed file. */
export async function readJson(file) {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8'))
  } catch {
    return undefined
  }
}

/**
 * Depth-first walk collecting regular files. Symlinks are followed only when
 * `followSymlinks` is true (a profile `node_modules` is mostly links, so the
 * caller decides). A hard file cap bounds pathological trees instead of
 * throwing.
 * @param {string} root - directory to walk.
 * @param {{filter?: (fullPath: string, name: string) => boolean, maxFiles?: number, maxDepth?: number, followSymlinks?: boolean}} [options]
 * @returns {Promise<{files: string[], truncated: boolean}>}
 */
export async function walkFiles(root, options = {}) {
  const {
    filter = () => true,
    maxFiles = 20000,
    maxDepth = 16,
    followSymlinks = false,
  } = options
  const files = []
  const stack = [{ dir: root, depth: 0 }]
  while (stack.length > 0 && files.length < maxFiles) {
    const { dir, depth } = stack.pop()
    let entries
    try {
      entries = await fs.readdir(dir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name)
      let directory = entry.isDirectory()
      let file = entry.isFile()
      if (entry.isSymbolicLink()) {
        if (!followSymlinks) continue
        const stat = await statOrNull(full)
        if (stat === null) continue
        directory = stat.isDirectory()
        file = stat.isFile()
      }
      if (directory) {
        if (depth + 1 <= maxDepth) stack.push({ dir: full, depth: depth + 1 })
        continue
      }
      if (!file) continue
      if (!filter(full, entry.name)) continue
      files.push(full)
      if (files.length >= maxFiles) break
    }
  }
  return { files, truncated: files.length >= maxFiles }
}

/** Collapse a path onto forward slashes for stable report keys and hashes. */
export function toPosix(target) {
  return target.split(path.sep).join('/')
}

/** Filesystem-safe UTC stamp such as `2026-12-04T20-12-44-123Z`. */
export function stamp(date = new Date()) {
  return date.toISOString().replace(/[:.]/g, '-')
}

/**
 * Move a file or directory, falling back to copy+remove across volumes.
 * Never overwrites silently: the caller resolves conflicts beforehand.
 */
export async function movePath(from, to) {
  await fs.mkdir(path.dirname(to), { recursive: true })
  try {
    await fs.rename(from, to)
    return
  } catch (error) {
    if (error && error.code !== 'EXDEV' && error.code !== 'EPERM' && error.code !== 'EACCES') throw error
  }
  await fs.cp(from, to, { recursive: true, force: false, errorOnExist: true })
  await fs.rm(from, { recursive: true, force: true })
}

/** Copy a file or directory preserving nothing but content, creating parents. */
export async function copyPath(from, to) {
  await fs.mkdir(path.dirname(to), { recursive: true })
  await fs.cp(from, to, { recursive: true, force: true })
}

/** Human byte count (`1.4 MB`). */
export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value >= 10 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`
}

/** Milliseconds as `123 ms` / `1.4 s`. */
export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '0 ms'
  if (ms < 1000) return `${Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

/** Truncate a string for report output, marking the omission. */
export function preview(text, limit = 160) {
  const flat = String(text ?? '').replace(/\s+/g, ' ').trim()
  if (flat.length <= limit) return flat
  return `${flat.slice(0, limit)}… (+${flat.length - limit} chars)`
}
