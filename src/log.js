/**
 * Two-channel audit trail: the harness logger for the operator's console, and
 * an append-only JSONL file that survives a restart and can be read by the CLI
 * even when the host will not boot.
 * @module dsh-purge-guard/log
 */

import fs from 'node:fs/promises'
import path from 'node:path'

/**
 * Create a logger bound to one harness home.
 * @param {{logPath?: string, enabled?: boolean, sink?: {info: Function, warn: Function, error: Function}}} [options]
 * @returns {{info: (event: string, detail?: object) => void, warn: (event: string, detail?: object) => void, error: (event: string, detail?: object) => void, read: (limit?: number) => Promise<object[]>}}
 */
export function createLogger(options = {}) {
  const { logPath = '', enabled = true, sink } = options
  /** Serialise writes so concurrent log calls cannot interleave a line. */
  let queue = Promise.resolve()

  /** Append one JSON line, never rejecting into the caller. */
  const append = (level, event, detail) => {
    if (!enabled || logPath === '') return
    const record = { at: new Date().toISOString(), level, event, ...(detail ?? {}) }
    queue = queue
      .then(async () => {
        await fs.mkdir(path.dirname(logPath), { recursive: true })
        await fs.appendFile(logPath, `${JSON.stringify(record)}\n`, 'utf8')
      })
      .catch(() => {})
  }

  const emit = (level, event, detail) => {
    append(level, event, detail)
    if (!sink) return
    const line = `[purge-guard] ${event}${detail && Object.keys(detail).length > 0 ? ` ${JSON.stringify(detail)}` : ''}`
    try {
      if (level === 'error') sink.error(line)
      else if (level === 'warn') sink.warn(line)
      else sink.info(line)
    } catch {
      // A host logger that throws must not break a scan.
    }
  }

  return {
    info: (event, detail) => emit('info', event, detail),
    warn: (event, detail) => emit('warn', event, detail),
    error: (event, detail) => emit('error', event, detail),
    async read(limit = 200) {
      if (logPath === '') return []
      try {
        const text = await fs.readFile(logPath, 'utf8')
        return text
          .split('\n')
          .filter((line) => line.trim() !== '')
          .slice(-limit)
          .map((line) => {
            try {
              return JSON.parse(line)
            } catch {
              return { at: '', level: 'info', event: 'unparsed', raw: line }
            }
          })
      } catch {
        return []
      }
    },
  }
}

/** A logger that discards everything, for tests and `--quiet`. */
export const NULL_LOGGER = {
  info: () => {},
  warn: () => {},
  error: () => {},
  read: async () => [],
}
