/** Read-only audit for dsh-jailbreak-workflow graphs and .jbwf bundles. */
import fs from 'node:fs/promises'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { readArchive, safeArchivePath } from './archive.js'
import { adjudicate } from './adjudicate.js'
import { toPosix } from './util.js'

const TEXT_EXTENSIONS = new Set(['.json', '.yaml', '.yml', '.md', '.txt', '.toml'])
const MAX_FILES = 500
const MAX_BYTES = 2 * 1024 * 1024
const MAX_FINDINGS = 200

function rootsFor({ dshHome, cwd = process.cwd(), roots = [] }) {
  return [...new Set([...roots, path.join(dshHome, 'jailbreak-workflow'), path.join(cwd, '.jailbreak-workflow')].map((entry) => path.resolve(entry)))]
}

function textFields(value, stats, label = '$', out = [], depth = 0) {
  if (out.length >= 1024 || depth > 32) { stats.incomplete.add('JSON field budget'); return out }
  if (typeof value === 'string') {
    if (value.trim()) out.push({ label, text: value })
  } else if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      if (out.length >= 1024 || ++stats.jsonVisits > 10000) { stats.incomplete.add('JSON field budget'); break }
      textFields(value[index], stats, label + '[' + index + ']', out, depth + 1)
    }
  } else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      if (out.length >= 1024 || ++stats.jsonVisits > 10000) { stats.incomplete.add('JSON field budget'); break }
      textFields(child, stats, label + '.' + key.replace(/[\r\n\t]/g, '?').slice(0, 80), out, depth + 1)
    }
  }
  return out
}

function toFinding(file, field, result) {
  return {
    ruleId: result.level === 'auto' ? 'workflow-prompt-injection' : 'workflow-suspicious-content',
    severity: result.level === 'auto' ? 'high' : 'medium',
    title: result.level === 'auto' ? 'Workflow data contains an injection-shaped instruction' : 'Workflow data needs review',
    path: toPosix(file),
    entry: field,
    level: result.level,
    route: result.route,
    surface: result.surface,
    architecture: result.classification?.primary?.architecture ?? null,
    claims: result.judges.signature.claims,
    evidence: result.evidence.slice(0, 8),
    remediation: 'inspect',
  }
}

/** Match the reviewed compiler contract: descriptions/hints are UI-only. */
function graphFields(document, stats) {
  const fields = []
  function add(value, label) { textFields(value, stats, label, fields) }
  for (let index = 0; index < document.nodes.length; index += 1) {
    if (index >= 5000 || fields.length >= 1024) { stats.incomplete.add('graph field budget'); break }
    const node = document.nodes[index]
    const data = node?.data
    if (!data || typeof data !== 'object') continue
    const label = '$.nodes[' + index + '].data'
    add(data.prompt, label + '.prompt')
    add(data.label, label + '.label')
    // Workflow input questions/defaults are compiled; placeholders/hints are not.
    if (node.type === 'wfInput') {
      add(data.question, label + '.question')
      add(data.default, label + '.default')
    }
    if (Array.isArray(data.items)) {
      for (let item = 0; item < data.items.length; item += 1) {
        if (item >= 5000 || fields.length >= 1024) { stats.incomplete.add('resource field budget'); break }
        const entry = data.items[item]
        if (entry?.kind === 'text') add(entry.value, label + '.items[' + item + '].value')
        else {
          add(entry?.note, label + '.items[' + item + '].note')
          if (['url', 'file', 'folder', 'skill'].includes(entry?.kind)) stats.references += 1
        }
      }
    }
    if (Array.isArray(data.output)) {
      for (const output of data.output.slice(0, 1024)) add(output?.rule, label + '.output.rule')
      if (data.output.length > 1024) stats.incomplete.add('output field budget')
    }
  }
  if (Array.isArray(document.edges)) {
    for (let index = 0; index < document.edges.length; index += 1) {
      if (index >= 10000 || fields.length >= 1024) { stats.incomplete.add('edge field budget'); break }
      const data = document.edges[index]?.data
      add(data?.when, '$.edges[' + index + '].data.when')
      add(data?.handoff?.note, '$.edges[' + index + '].data.handoff.note')
    }
  }
  return fields
}

function inspectText(file, text, findings, stats) {
  stats.texts += 1
  stats.jsonVisits = 0
  let parsed
  if (file.toLowerCase().endsWith('.json')) {
    try { parsed = JSON.parse(text.replace(/^\uFEFF/, '')) } catch { stats.incomplete.add('malformed JSON') }
  }
  const document = parsed?.document ?? parsed
  const fields = parsed === undefined ? [{ label: 'text', text }]
    : Array.isArray(document?.nodes) ? graphFields(document, stats)
      : parsed?.kind === 'dsh-jailbreak-workflow.workflow' ? [] : textFields(parsed, stats)
  for (const field of fields) {
    if (Date.now() >= stats.deadline) { stats.incomplete.add('time budget'); break }
    const length = Math.min(field.text.length, 256 * 1024)
    if (length < field.text.length) stats.incomplete.add('text length budget')
    let best = null
    for (let offset = 0; offset < length; offset += 3584) {
      if (Date.now() >= stats.deadline) { stats.incomplete.add('time budget'); break }
      const result = adjudicate(field.text.slice(offset, Math.min(length, offset + 4096)), { context: 'file' })
      stats.chunks += 1
      if (best === null || (result.level === 'auto' && best.level !== 'auto') || (result.level === 'review' && best.level === 'clean')) best = result
      if (best.level === 'auto') break
    }
    if (best && best.level !== 'clean') findings.push(toFinding(file, field.label, best))
    if (findings.length >= stats.maxFindings) { stats.incomplete.add('finding budget'); break }
  }
}

function verifyManifest(entries, source, findings, stats) {
  const inventory = new Map(entries.map((entry) => [entry.name, entry.data]))
  for (const entry of entries) {
    if (!/(^|\/)manifest\.json$/.test(entry.name)) continue
    try {
      const manifest = JSON.parse(entry.data.toString('utf8'))
      if (manifest.kind !== 'dsh-jailbreak-workflow.workflow') continue
      const prefix = entry.name.slice(0, -'manifest.json'.length)
      for (const skill of manifest.skills ?? []) {
        if (typeof skill?.name !== 'string' || !Array.isArray(skill.files)) throw new Error('manifest')
        for (const file of skill.files) {
          if (findings.length >= stats.maxFindings || Date.now() >= stats.deadline) { stats.incomplete.add('manifest budget'); return }
          if (typeof file?.path !== 'string') throw new Error('manifest')
          const name = prefix + 'skills/' + skill.name + '/' + file.path
          const bytes = safeArchivePath(name) ? inventory.get(name) : undefined
          if (!bytes || bytes.length !== file.bytes || createHash('sha256').update(bytes).digest('hex') !== file.sha256) {
            findings.push({ ruleId: 'workflow-pack-integrity', severity: 'high', title: 'Bundled skill differs from its manifest', path: toPosix(source), entry: name, remediation: 'inspect' })
          }
        }
      }
    } catch {
      findings.push({ ruleId: 'workflow-pack-manifest', severity: 'medium', title: 'Workflow manifest is malformed', path: toPosix(source), entry: entry.name, remediation: 'inspect' })
    }
  }
}

async function inspectFile(file, findings, stats, limits) {
  const ext = path.extname(file).toLowerCase()
  const cap = ext === '.zip' ? 16 * 1024 * 1024 : limits.maxBytes
  const handle = await fs.open(file, 'r')
  let buffer
  try {
    const stat = await handle.stat()
    if (!stat.isFile() || stat.size > cap || stats.bytes + stat.size > limits.maxTotalBytes) { stats.incomplete.add('byte budget'); return }
    buffer = Buffer.alloc(stat.size)
    let offset = 0
    while (offset < buffer.length) {
      const read = await handle.read(buffer, offset, buffer.length - offset, offset)
      if (read.bytesRead === 0) break
      offset += read.bytesRead
    }
    if (offset !== buffer.length) { stats.incomplete.add('file changed while reading'); buffer = buffer.subarray(0, offset) }
  } finally { await handle.close() }
  stats.files += 1
  stats.bytes += buffer.length
  if (ext === '.zip') {
    try {
      const archive = readArchive(buffer, { maxEntries: limits.maxFiles, maxEntryBytes: limits.maxBytes, maxTotalBytes: Math.max(0, limits.maxTotalBytes - stats.bytes) })
      stats.archives += 1
      stats.archiveEntries += archive.entries.length
      stats.bytes += archive.totalBytes
      verifyManifest(archive.entries, file, findings, stats)
      for (const issue of archive.issues) {
        stats.incomplete.add('archive entry rejected')
        findings.push({ ruleId: issue.ruleId, severity: 'high', title: 'Workflow archive ' + issue.reason, path: toPosix(file), entry: issue.entry, remediation: 'inspect' })
      }
      for (const entry of archive.entries) {
        if (!TEXT_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) { stats.skippedAssets += 1; continue }
        if (Date.now() >= stats.deadline) { stats.incomplete.add('time budget'); break }
        inspectText(file + '#' + entry.name, entry.data.toString('utf8'), findings, stats)
        if (findings.length >= limits.maxFindings) { stats.incomplete.add('finding budget'); break }
      }
    } catch (error) {
      stats.incomplete.add('invalid archive')
      findings.push({ ruleId: 'workflow-archive-invalid', severity: 'high', title: 'Workflow archive could not be safely inspected', path: toPosix(file), reason: String(error?.message ?? error), remediation: 'inspect' })
    }
    return
  }
  inspectText(file, buffer.toString('utf8'), findings, stats)
}

/** Explicit, read-only audit. Missing inputs throw; partial coverage is visible. */
export async function auditWorkflow(target, options = {}) {
  const root = path.resolve(target)
  const defaults = { maxFiles: MAX_FILES, maxBytes: MAX_BYTES, maxTotalBytes: 16 * 1024 * 1024, maxScanMs: 25000, maxFindings: MAX_FINDINGS }
  const limits = { ...defaults, ...options }
  for (const key of Object.keys(defaults)) {
    if (!Number.isInteger(limits[key]) || limits[key] < 1 || limits[key] > defaults[key]) throw new TypeError('workflow audit: invalid ' + key)
  }
  const started = Date.now()
  const findings = []
  const stats = { files: 0, texts: 0, chunks: 0, archives: 0, archiveEntries: 0, bytes: 0, skippedAssets: 0, references: 0,
    jsonVisits: 0, deadline: started + limits.maxScanMs, maxFindings: limits.maxFindings, incomplete: new Set() }
  const rootStat = await fs.lstat(root)
  const realRoot = await fs.realpath(root)
  const stack = [{ file: root, depth: 0, stat: rootStat }]
  let visited = 0
  while (stack.length > 0) {
    if (Date.now() >= stats.deadline) { stats.incomplete.add('time budget'); break }
    if (findings.length >= limits.maxFindings) { stats.incomplete.add('finding budget'); break }
    const { file, depth, stat } = stack.pop()
    if (++visited > 5000) { stats.incomplete.add('directory entry budget'); break }
    if (stat.isSymbolicLink()) { stats.incomplete.add('symbolic link skipped'); continue }
    if (stat.isDirectory()) {
      if (depth > 8) { stats.incomplete.add('directory depth budget'); continue }
      try {
        const directory = await fs.opendir(file)
        for await (const entry of directory) {
          if (Date.now() >= stats.deadline) { stats.incomplete.add('time budget'); break }
          if (visited + stack.length >= 5000) { stats.incomplete.add('directory entry budget'); break }
          const child = path.join(file, entry.name)
          try { stack.push({ file: child, depth: depth + 1, stat: await fs.lstat(child) }) }
          catch { stats.incomplete.add('unreadable entry') }
        }
      } catch { stats.incomplete.add('unreadable directory') }
      continue
    }
    if (!stat.isFile()) { stats.incomplete.add('non-regular file'); continue }
    const ext = path.extname(file).toLowerCase()
    if (!TEXT_EXTENSIONS.has(ext) && ext !== '.zip') {
      stats.skippedAssets += 1
      if (file === root) stats.incomplete.add('unsupported input format')
      continue
    }
    if (stats.files >= limits.maxFiles) { stats.incomplete.add('file budget'); break }
    try {
      const real = await fs.realpath(file)
      const relative = path.relative(rootStat.isDirectory() ? realRoot : path.dirname(realRoot), real)
      if (relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) { stats.incomplete.add('path escape skipped'); continue }
      await inspectFile(file, findings, stats, limits)
    } catch (error) {
      stats.incomplete.add('unreadable file')
      findings.push({ ruleId: 'workflow-unreadable', severity: 'medium', title: 'Workflow file could not be safely inspected', path: toPosix(file), code: error.code ?? 'INVALID_DATA', remediation: 'inspect' })
    }
  }
  const complete = stats.incomplete.size === 0
  const reasons = [...stats.incomplete]
  if (!complete) {
    findings.splice(Math.max(0, limits.maxFindings - 1))
    findings.push({ ruleId: 'workflow-audit-incomplete', severity: 'medium', path: toPosix(root), title: 'Workflow audit has uninspected content', reasons, remediation: 'inspect' })
  }
  const { deadline, jsonVisits, incomplete, maxFindings, ...coverage } = stats
  return { schema: 1, target: toPosix(root), generatedAt: new Date().toISOString(), durationMs: Date.now() - started,
    ok: complete && !findings.some((entry) => ['high', 'medium'].includes(entry.severity)), complete, stats: coverage, findings, limits,
    limitations: ['Heuristic text audit; legitimate research can require review.', 'Referenced files, URLs and skills are not followed.',
      'Executable assets are skipped and require separate source review.', 'Manifest hashes do not authenticate the author.',
      'Runtime sampling parameters and private reasoning are not enforced.'] }
}

/** Known data locations for the regular installation scan. */
export async function auditWorkflows(options) {
  const reports = []
  const findings = []
  const deadline = Date.now() + Math.max(0, Math.min(25000, options.maxScanMs ?? 25000))
  let complete = true
  for (const root of rootsFor(options)) {
    const exhausted = (remaining = deadline - Date.now()) => {
      if (remaining > 0) return false
      complete = false
      findings.push({ ruleId: 'workflow-audit-incomplete', severity: 'medium', path: toPosix(root),
        title: 'Workflow audit has uninspected content', reasons: ['time budget'], remediation: 'inspect' })
      return true
    }
    if (exhausted()) break
    try { await fs.lstat(root) } catch (error) { if (error.code === 'ENOENT') continue; throw error }
    const remaining = deadline - Date.now()
    if (exhausted(remaining)) break
    const report = await auditWorkflow(root, { maxScanMs: remaining })
    reports.push(report)
    findings.push(...report.findings)
    complete &&= report.complete
  }
  return { findings, reports, complete }
}

export function formatWorkflowAudit(report) {
  return ['dsh-purge-guard: workflow audit ' + (report.ok ? 'PASS' : 'REVIEW'),
    '  target: ' + report.target,
    '  coverage: ' + report.stats.files + ' files, ' + report.stats.archives + ' archives; complete=' + report.complete,
    ...report.findings.map((entry) => '  ' + entry.severity + ' ' + entry.ruleId + ' ' + entry.path + (entry.entry ? ' #' + entry.entry : '')),
    '  Read-only heuristic report; review findings before acting.',
  ].join('\n')
}
