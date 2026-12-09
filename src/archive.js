/** Bounded ZIP reader for static analysis. Never extracts or executes entries. */
import { inflateRawSync } from 'node:zlib'

const crcTable = Array.from({ length: 256 }, (_, value) => {
  let crc = value
  for (let bit = 0; bit < 8; bit += 1) crc = crc & 1 ? 0xEDB88320 ^ (crc >>> 1) : crc >>> 1
  return crc >>> 0
})

export function crc32(data) {
  let crc = 0xFFFFFFFF
  for (const byte of data) crc = crcTable[(crc ^ byte) & 255] ^ (crc >>> 8)
  return (crc ^ 0xFFFFFFFF) >>> 0
}

export function safeArchivePath(name) {
  if (!name || /[\x00-\x1F:\\]/.test(name) || name.startsWith('/')) return false
  const parts = name.replace(/\/$/, '').split('/')
  return parts.every((part) => part && part !== '.' && part !== '..' && !/[. ]$/.test(part)
    && !/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part))
}

/** Validate central/local headers, bounds, CRC, duplicates and link attributes. */
export function readArchive(buffer, options = {}) {
  const { maxEntries = 512, maxEntryBytes = 2 * 1024 * 1024, maxTotalBytes = 16 * 1024 * 1024 } = options
  const entries = []
  const issues = []
  const issue = (ruleId, entry, reason) => issues.push({ ruleId, entry, reason })
  let end = -1
  for (let offset = buffer.length - 22; offset >= Math.max(0, buffer.length - 65557); offset -= 1) {
    if (buffer.readUInt32LE(offset) === 0x06054B50 && offset + 22 + buffer.readUInt16LE(offset + 20) === buffer.length) {
      end = offset
      break
    }
  }
  if (end < 0) throw new Error('workflow archive: missing ZIP end record')
  const count = buffer.readUInt16LE(end + 10)
  const size = buffer.readUInt32LE(end + 12)
  const start = buffer.readUInt32LE(end + 16)
  if (buffer.readUInt16LE(end + 4) || buffer.readUInt16LE(end + 6)
    || buffer.readUInt16LE(end + 8) !== count || count === 0xFFFF || start === 0xFFFFFFFF
    || size === 0xFFFFFFFF || start + size !== end) {
    throw new Error('workflow archive: unsupported ZIP64, multipart or inconsistent directory')
  }
  if (count > maxEntries) throw new Error('workflow archive: entry budget exceeded')
  let cursor = start
  let total = 0
  const names = new Set()
  const ranges = []
  for (let index = 0; index < count; index += 1) {
    if (cursor + 46 > end || buffer.readUInt32LE(cursor) !== 0x02014B50) throw new Error('workflow archive: invalid central directory')
    const flags = buffer.readUInt16LE(cursor + 8)
    const method = buffer.readUInt16LE(cursor + 10)
    const crc = buffer.readUInt32LE(cursor + 16)
    const compressed = buffer.readUInt32LE(cursor + 20)
    const uncompressed = buffer.readUInt32LE(cursor + 24)
    const nameLength = buffer.readUInt16LE(cursor + 28)
    const extraLength = buffer.readUInt16LE(cursor + 30)
    const commentLength = buffer.readUInt16LE(cursor + 32)
    const disk = buffer.readUInt16LE(cursor + 34)
    const mode = buffer.readUInt32LE(cursor + 38) >>> 16
    const local = buffer.readUInt32LE(cursor + 42)
    const next = cursor + 46 + nameLength + extraLength + commentLength
    if (next > end) throw new Error('workflow archive: truncated entry')
    const nameBytes = buffer.subarray(cursor + 46, cursor + 46 + nameLength)
    const name = nameBytes.toString('utf8')
    cursor = next
    const reject = (reason) => issue('workflow-archive-invalid', name, reason)
    if (!safeArchivePath(name) || name.includes('\uFFFD')) {
      issue('workflow-archive-path', name, 'unsafe entry path')
      continue
    }
    const key = name.toLowerCase().replace(/\/$/, '')
    if (names.has(key)) { reject('duplicate path'); continue }
    names.add(key)
    if ((mode & 0xF000) === 0xA000) { reject('symbolic link'); continue }
    if (disk || flags & 0x2041 || ![0, 8].includes(method)) { reject('encrypted or unsupported entry'); continue }
    if (uncompressed > maxEntryBytes || total + uncompressed > maxTotalBytes) {
      reject('decompression budget exceeded')
      continue
    }
    if (local + 30 > start || buffer.readUInt32LE(local) !== 0x04034B50) { reject('invalid local header'); continue }
    const localNameLength = buffer.readUInt16LE(local + 26)
    const localExtraLength = buffer.readUInt16LE(local + 28)
    const dataStart = local + 30 + localNameLength + localExtraLength
    const dataEnd = dataStart + compressed
    if (dataEnd > start || dataStart > start || flags !== buffer.readUInt16LE(local + 6)
      || method !== buffer.readUInt16LE(local + 8)
      || !nameBytes.equals(buffer.subarray(local + 30, local + 30 + localNameLength))
      || ranges.some(([left, right]) => local < right && dataEnd > left)) {
      reject('local entry mismatch or overlap')
      continue
    }
    ranges.push([local, dataEnd])
    if (!(flags & 8) && (crc !== buffer.readUInt32LE(local + 14)
      || compressed !== buffer.readUInt32LE(local + 18) || uncompressed !== buffer.readUInt32LE(local + 22))) {
      reject('size or CRC header mismatch')
      continue
    }
    // Charge attempts too, even if the payload lies about its declared size.
    total += uncompressed
    try {
      const bytes = buffer.subarray(dataStart, dataEnd)
      const data = method === 0 ? bytes : inflateRawSync(bytes, { maxOutputLength: Math.min(maxEntryBytes, uncompressed + 1) })
      if (data.length !== uncompressed || crc32(data) !== crc) { reject('content size or CRC mismatch'); continue }
      if (!name.endsWith('/')) entries.push({ name, data })
    } catch {
      reject('invalid or oversized compressed data')
    }
  }
  if (cursor !== start + size) throw new Error('workflow archive: directory size mismatch')
  return { entries, issues, totalBytes: total }
}
