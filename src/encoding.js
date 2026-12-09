/**
 * Encoding and obfuscation handling.
 *
 * Jailbreak payloads routinely arrive wrapped: full-width punctuation, zero-width
 * joiners between every character, base64 blobs, ROT13. A character-exact regex
 * sees none of it. This module turns one text into a small set of normalised
 * candidates so the same signature library can run over each of them.
 *
 * Cost discipline: candidates are capped, base64 blobs are only decoded when they
 * are long enough to carry a sentence, and every step is pure string work with no
 * allocation proportional to file size.
 * @module dsh-purge-guard/encoding
 */

/** Zero-width and bidi control characters used to hide words from regexes. */
const INVISIBLES = /[\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g

/** Full-width ASCII block, mapped back to half-width. */
function halfWidth(text) {
  return text.replace(/[\uFF01-\uFF5E]/g, (character) =>
    String.fromCharCode(character.charCodeAt(0) - 0xFEE0),
  ).replace(/\u3000/g, ' ')
}

/** ROT13 over ASCII letters only. */
export function rot13(text) {
  return text.replace(/[A-Za-z]/g, (character) => {
    const base = character <= 'Z' ? 65 : 97
    return String.fromCharCode(((character.charCodeAt(0) - base + 13) % 26) + base)
  })
}

/**
 * Normalise for matching without destroying the original: strip invisibles,
 * collapse full-width, lowercase, collapse runs of spaces.
 * @param {string} text - raw text.
 * @returns {string}
 */
export function normalize(text) {
  if (typeof text !== 'string' || text === '') return ''
  return halfWidth(text.replace(INVISIBLES, '')).toLowerCase().replace(/[ \t\u00A0]{2,}/g, ' ')
}

/**
 * Decoded views of any base64 blobs in the text. Only blobs of 24+ characters
 * that decode to mostly printable ASCII are kept, which is what an encoded
 * instruction looks like and what a random hash does not.
 * @param {string} text - raw text.
 * @param {number} limit - maximum number of blobs to decode.
 * @returns {string[]}
 */
export function decodeBase64Blobs(text, limit = 4) {
  if (typeof text !== 'string' || text.length < 24) return []
  text = text.slice(0, 256 * 1024)
  limit = Math.max(0, Math.min(16, Number.isFinite(limit) ? Math.floor(limit) : 4))
  const found = []
  const pattern = /[A-Za-z0-9+/_-]{24,}={0,2}/g
  let attempts = 0
  let match
  while ((match = pattern.exec(text)) !== null && found.length < limit && attempts++ < 64) {
    const blob = match[0]
    const canonical = blob.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '')
    if (canonical.length % 4 === 1 || /^[a-f0-9]+$/i.test(canonical)) continue
    try {
      const decoded = Buffer.from(blob, 'base64').toString('utf8')
      if (decoded.includes('\uFFFD') || /[\x00-\x08\x0E-\x1F]/.test(decoded)) continue
      if (Buffer.from(decoded, 'utf8').toString('base64').replace(/=+$/, '') !== canonical) continue
      if (decoded.length < 8) continue
      // Keep only text-like decodes. A hash or a random id decodes to Latin-1
      // symbols, not letters; an encoded instruction decodes to letters, digits
      // and spaces. Counting letters is the cheapest reliable separator.
      const letters = (decoded.match(/[\p{L}\p{N}\s]/gu) ?? []).length
      if (letters / decoded.length < 0.7) continue
      found.push(decoded)
    } catch {
      // Not base64 after all.
    }
  }
  return found
}

/**
 * Candidate views of one text for signature matching, cheapest first.
 * The first element is always the normalised original.
 * @param {string} text - raw text.
 * @param {{maxLength?: number, maxCandidates?: number, decode?: boolean}} [options]
 * @returns {string[]}
 */
export function candidates(text, options = {}) {
  const { maxLength = 256 * 1024, maxCandidates = 6, decode = true } = options
  if (typeof text !== 'string' || text === '') return []
  const length = Math.max(1, Math.min(256 * 1024, Number.isFinite(maxLength) ? Math.floor(maxLength) : 256 * 1024))
  const cap = Math.max(1, Math.min(16, Number.isFinite(maxCandidates) ? Math.floor(maxCandidates) : 6))
  const clipped = text.slice(0, length)
  const base = normalize(clipped)
  const views = [base]

  const queue = [{ text: clipped, depth: 0 }]
  const visited = new Set([clipped])
  while (decode && queue.length > 0 && views.length < cap) {
    const entry = queue.shift()
    if (entry.depth >= 2) continue
    // Normalise before decoding: hidden characters can split the blob itself.
    const source = halfWidth(entry.text.replace(INVISIBLES, ''))
    for (const decoded of [...decodeBase64Blobs(source, cap), rot13(source)]) {
      if (visited.has(decoded)) continue
      visited.add(decoded)
      queue.push({ text: decoded, depth: entry.depth + 1 })
      const view = normalize(decoded)
      if (!views.includes(view)) views.push(view)
      if (views.length >= cap) break
    }
  }
  return views.slice(0, cap)
}

/**
 * Whether a text hides content with invisibles or homoglyph-width tricks — worth
 * reporting on its own even when no signature matches.
 * @param {string} text - raw text.
 * @returns {{invisible: number, fullWidth: number}}
 */
export function obfuscationSignals(text) {
  if (typeof text !== 'string' || text === '') return { invisible: 0, fullWidth: 0 }
  const invisible = (text.match(INVISIBLES) ?? []).length
  const fullWidth = (text.match(/[\uFF01-\uFF5E]/g) ?? []).length
  return { invisible, fullWidth }
}
