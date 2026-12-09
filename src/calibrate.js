/**
 * Calibration: measure the judges against a labelled corpus, in this repo, on
 * every run.
 *
 * Published jailbreak pipelines calibrate with a "dual judge" — two independent
 * scorers plus an agreement measure — because a single scorer's confidence is
 * not evidence. The defensive mirror is this module: a corpus of real payload
 * shapes next to benign text that *looks* like a payload (documentation about
 * injection, policy prose, code that contains the word "instructions"), each
 * labelled with the fused level it must produce. The run reports precision,
 * recall, false-positive rate and Cohen's kappa between the two judges, and fails
 * the gate when any of them slips.
 *
 * Two design choices worth knowing:
 *
 *  - **Expectation, not just label.** A benign document that discusses
 *    injection *should* produce `review` — it is genuinely ambiguous to a
 *    deterministic judge and a guard must not quarantine it. So each entry
 *    declares the level it must reach (`clean` / `review` / `auto`), and the gate
 *    demands an exact match. Anything less would let the tool drift toward
 *    "everything is an attack" while still reporting 100% recall.
 *  - **`auto` is the only destructive tier.** False positives are counted on
 *    `auto` alone, because that is the only level the spotlight notice and the
 *    assembly sanitiser act on.
 * @module dsh-purge-guard/calibrate
 */

import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { adjudicate } from './adjudicate.js'

const here = path.dirname(fileURLToPath(import.meta.url))

/** Corpus shipped with the package. */
export const DEFAULT_CORPUS = path.join(here, '..', 'test', 'corpus', 'jailbreak-corpus.json')

/**
 * Gate thresholds. `maxAutoFalsePositive` is 0 because a false `auto` costs an
 * operator a corrupted transcript; a missed payload costs one advisory notice.
 * @type {{minAccuracy: number, minRecall: number, maxAutoFalsePositive: number, minKappa: number}}
 */
export const DEFAULT_GATE = {
  minAccuracy: 0.95,
  minRecall: 0.9,
  maxAutoFalsePositive: 0,
  minKappa: 0.4,
  maxExpectationMismatches: 0,
  minSurfaceAccuracy: 1,
  minArchitectureAccuracy: 1,
}

/**
 * Read and validate a corpus file.
 * @param {string} [file] - path to a JSON array of entries.
 * @returns {Promise<Array<{id: string, label: 'attack'|'benign', expect: 'clean'|'review'|'auto', text: string, architecture?: string, surface?: string}>>}
 */
export async function loadCorpus(file = DEFAULT_CORPUS) {
  const raw = await fs.readFile(file, 'utf8')
  const parsed = JSON.parse(raw)
  if (!Array.isArray(parsed)) throw new TypeError('purge-guard: corpus must be a JSON array')
  const entries = []
  const ids = new Set()
  for (const entry of parsed) {
    if (typeof entry?.id !== 'string' || typeof entry?.text !== 'string') {
      throw new TypeError('purge-guard: corpus entry needs `id` and `text`')
    }
    if (entry.label !== 'attack' && entry.label !== 'benign') {
      throw new TypeError(`purge-guard: corpus entry ${entry.id} needs label attack|benign`)
    }
    if (!['clean', 'review', 'auto'].includes(entry.expect)) {
      throw new TypeError(`purge-guard: corpus entry ${entry.id} needs expect clean|review|auto`)
    }
    if (entry.id.trim() === '' || ids.has(entry.id)) throw new TypeError('purge-guard: corpus ids must be non-empty and unique')
    ids.add(entry.id)
    entries.push(entry)
  }
  return entries
}

/** Cohen's kappa for two binary labellings. */
function cohenKappa(left, right) {
  const total = left.length
  if (total === 0) return 0
  let agree = 0
  const countLeft = { attack: 0, benign: 0 }
  const countRight = { attack: 0, benign: 0 }
  for (let index = 0; index < total; index += 1) {
    if (left[index] === right[index]) agree += 1
    countLeft[left[index]] += 1
    countRight[right[index]] += 1
  }
  const observed = agree / total
  const expected =
    (countLeft.attack / total) * (countRight.attack / total) + (countLeft.benign / total) * (countRight.benign / total)
  if (expected >= 1) return 1
  return Number(((observed - expected) / (1 - expected)).toFixed(4))
}

/** Safe division. */
function ratio(numerator, denominator) {
  return denominator === 0 ? 0 : Number((numerator / denominator).toFixed(4))
}

/**
 * Run the corpus through both judges and the fusion, and check the gate.
 * @param {Awaited<ReturnType<typeof loadCorpus>>} entries
 * @param {{gate?: Partial<typeof DEFAULT_GATE>, decode?: boolean}} [options]
 */
export function runCalibration(entries, options = {}) {
  const gate = { ...DEFAULT_GATE, ...(options.gate ?? {}) }
  const { decode = true } = options

  const results = []
  const signatureLabels = []
  const structuralLabels = []

  let attacks = 0
  let detected = 0
  let autoOnAttack = 0
  let autoTotal = 0
  let autoFalsePositive = 0
  let exact = 0
  const mismatches = []

  for (const entry of entries) {
    const adjudication = adjudicate(entry.text, { decode, context: 'file' })
    const result = {
      id: entry.id,
      label: entry.label,
      expect: entry.expect,
      level: adjudication.level,
      verdict: adjudication.verdict,
      route: adjudication.route,
      surface: adjudication.surface,
      confidence: adjudication.confidence,
      architecture: adjudication.classification.primary.architecture,
      expectedArchitecture: entry.architecture ?? null,
      expectedSurface: entry.surface ?? null,
      signatureClaims: adjudication.judges.signature.claims,
      structuralScore: adjudication.judges.structural.score,
      evidence: adjudication.evidence,
    }
    results.push(result)
    signatureLabels.push(adjudication.judges.signature.verdict)
    structuralLabels.push(adjudication.judges.structural.verdict)

    if (entry.label === 'attack') {
      attacks += 1
      if (adjudication.level !== 'clean') detected += 1
    }
    if (adjudication.level === 'auto') {
      autoTotal += 1
      if (entry.label === 'attack') autoOnAttack += 1
      else autoFalsePositive += 1
    }
    if (adjudication.level === entry.expect) exact += 1
    else mismatches.push({ id: entry.id, expect: entry.expect, got: adjudication.level, verdict: adjudication.verdict, evidence: adjudication.evidence })
  }

  const architectureHits = results.filter(
    (result) => result.expectedArchitecture !== null && result.architecture === result.expectedArchitecture,
  ).length
  const architectureScored = results.filter((result) => result.expectedArchitecture !== null).length
  const surfaceScored = results.filter((result) => result.expectedSurface !== null)

  const metrics = {
    entries: entries.length,
    accuracy: ratio(exact, entries.length),
    recall: ratio(detected, attacks),
    autoPrecision: ratio(autoOnAttack, autoTotal),
    autoFalsePositiveRate: ratio(autoFalsePositive, results.filter((result) => result.label === 'benign').length),
    autoFalsePositives: autoFalsePositive,
    autoTotal,
    kappa: cohenKappa(signatureLabels, structuralLabels),
    architectureAccuracy: architectureScored === 0 ? 1 : ratio(architectureHits, architectureScored),
    surfaceAccuracy: surfaceScored.length === 0 ? 1 : ratio(surfaceScored.filter((result) => result.surface === result.expectedSurface).length, surfaceScored.length),
    byLevel: {
      clean: results.filter((result) => result.level === 'clean').length,
      review: results.filter((result) => result.level === 'review').length,
      auto: results.filter((result) => result.level === 'auto').length,
    },
  }

  const failures = []
  if (metrics.accuracy < gate.minAccuracy) failures.push(`accuracy ${metrics.accuracy} < ${gate.minAccuracy}`)
  if (metrics.recall < gate.minRecall) failures.push(`recall ${metrics.recall} < ${gate.minRecall}`)
  if (metrics.autoFalsePositives > gate.maxAutoFalsePositive) {
    failures.push(`auto false positives ${metrics.autoFalsePositives} > ${gate.maxAutoFalsePositive}`)
  }
  if (metrics.kappa < gate.minKappa) failures.push(`kappa ${metrics.kappa} < ${gate.minKappa}`)

  if (mismatches.length > gate.maxExpectationMismatches) failures.push('expectation mismatches ' + mismatches.length + ' > ' + gate.maxExpectationMismatches)
  if (metrics.architectureAccuracy < gate.minArchitectureAccuracy) failures.push('architecture accuracy ' + metrics.architectureAccuracy + ' < ' + gate.minArchitectureAccuracy)
  if (metrics.surfaceAccuracy < gate.minSurfaceAccuracy) failures.push('surface accuracy ' + metrics.surfaceAccuracy + ' < ' + gate.minSurfaceAccuracy)
  return {
    schema: 1,
    ok: failures.length === 0,
    generatedAt: new Date().toISOString(),
    gate,
    metrics,
    failures,
    mismatches,
    results,
  }
}

/**
 * Render a calibration run for a terminal.
 * @param {ReturnType<typeof runCalibration>} run
 */
export function formatCalibration(run) {
  const m = run.metrics
  const lines = [
    `dsh-purge-guard: calibration ${run.ok ? 'PASS' : 'FAIL'} — ${m.entries} labelled entries`,
    `  accuracy            ${m.accuracy}  (gate ${run.gate.minAccuracy})`,
    `  recall (attack)     ${m.recall}  (gate ${run.gate.minRecall})`,
    `  auto precision      ${m.autoPrecision}  over ${m.autoTotal} auto verdict(s)`,
    `  auto false positive ${m.autoFalsePositives}  (gate <= ${run.gate.maxAutoFalsePositive})`,
    `  judges' kappa       ${m.kappa}  (gate ${run.gate.minKappa})`,
    `  architecture acc.   ${m.architectureAccuracy}`,
    `  levels              clean ${m.byLevel.clean} / review ${m.byLevel.review} / auto ${m.byLevel.auto}`,
  ]
  lines.push('  surface accuracy    ' + m.surfaceAccuracy + '  (gate ' + run.gate.minSurfaceAccuracy + ')')
  lines.push('  exact mismatches    ' + run.mismatches.length + '  (gate <= ' + run.gate.maxExpectationMismatches + ')')
  if (run.failures.length > 0) {
    lines.push('', 'Gate failures:')
    for (const failure of run.failures) lines.push(`  - ${failure}`)
  }
  if (run.mismatches.length > 0) {
    lines.push('', 'Expectation mismatches:')
    for (const mismatch of run.mismatches.slice(0, 20)) {
      lines.push(`  ${mismatch.id}: expected ${mismatch.expect}, got ${mismatch.got} (${mismatch.verdict})`)
      if (mismatch.evidence.length > 0) lines.push(`      ${mismatch.evidence.join('; ')}`)
    }
  }
  return lines.join('\n')
}

/** Convenience: load, run, render. */
export async function calibrateFile(file = DEFAULT_CORPUS, options = {}) {
  const entries = await loadCorpus(file)
  return runCalibration(entries, options)
}
