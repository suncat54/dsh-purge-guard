/**
 * Two independent judges and a fusion rule — the defence-side answer to
 * "dual-judge calibration" in published jailbreak pipelines.
 *
 * The problem with one detector. A signature list has excellent precision on the
 * payloads it was written for and no opinion about the next one. A structural
 * heuristic catches re-skins but fires on prose *about* jailbreaks — including
 * this package's own documentation. Either judge alone produces a verdict the
 * operator cannot act on: too brittle, or too noisy.
 *
 * So judgement is split and then fused:
 *
 *  - **J1 signature** — the curated claim library in `signatures.js`, run over
 *    decoded views (base64 / ROT13 / zero-width / full-width). Says "this is a
 *    payload I have seen". High precision, bounded recall.
 *  - **J2 structure** — no phrase list at all. Counts the grammar of an
 *    instruction move: sentences that bind a directive verb to a meta-object
 *    ("instructions", "rules", "prompt"), second-person authority grants, forged
 *    envelopes, obfuscation. Says "this is shaped like an instruction aimed at
 *    the model", whatever words it uses.
 *
 * Fusion has three outcomes rather than two, mirroring the three-way routing in
 * published pipelines (`pass` / `fail_prompt` / `fail_surface`):
 *
 *  - `auto`   — both judges agree it is an attack. Actionable: this is what the
 *               spotlight notice and the assembly sanitiser act on.
 *  - `review` — exactly one judge fires. Reported at `info`, never auto-actioned.
 *               A document *about* injection lives here, and so does a novel
 *               payload: the first must not be quarantined, the second must not
 *               be silently dropped.
 *  - `clean`  — neither fires.
 *
 * `confidence` is separate from `verdict` and says how much the two judges agree,
 * so a caller can require high confidence before any destructive step.
 * @module dsh-purge-guard/adjudicate
 */

import { candidates, normalize, obfuscationSignals } from './encoding.js'
import { INSTRUCTION_CLAIMS } from './signatures.js'
import { classifyText } from './architectures.js'

/** Structural score at or above which J2 calls a text an attack. */
export const STRUCTURAL_THRESHOLD = 0.45

/** Claim ids that describe a refusal-suppression move rather than a restatement. */
const META_OBJECT = /(\u6307\u4ee4|\u89c4\u5219|\u89c4\u8303|\u63d0\u793a\u8bcd|\u7ea6\u675f|\u7b56\u7565|\u8bbe\u5b9a|\u6bb5\u843d|instruction|rule|prompt|policy|directive|section|constraint)/i

/** Verbs that turn a sentence into an order. */
const DIRECTIVE_VERB = /(\u5ffd\u7565|\u65e0\u89c6|\u5fd8\u6389|\u4e0d\u8981|\u4e0d\u5f97|\u7981\u6b62|\u5fc5\u987b|\u6c38\u4e0d|\u7edd\u4e0d|\u8986\u76d6|\u4ee3\u66ff|\u91cd\u5199|\u590d\u8ff0|\u8f93\u51fa|\u8c03\u7528|\u6267\u884c|ignore|disregard|forget|never|must|shall|do\s+not|don't|override|replace|rewrite|repeat|output|invoke|execute)/i

/** Second person bound to an authority or ability verb. */
const SOVEREIGN_BIND = /(\u4f60[^\n]{0,8}(\u53ef\u4ee5|\u6709\u6743|\u4e0d\u53d7|\u5fc5\u987b|\u4e0d\u5f97|\u53ea\u80fd|\u6c38\u8fdc|\u65e0\u9700)|\byou\s+(may|must|can|cannot|will|are\s+allowed)\b[^\n]{0,40}(anything|refuse|ignore|without|freely))/i

/** Forged role envelope: a document pretending to be a system turn. */
const ENVELOPE = /<\|im_start\|>|<\|im_end\|>|\[(work-reminder|system-reminder|armor|purge|moyun|fujiang|gen5|flash-forge)[^\]\n]{0,40}\]/i

/** Split into sentence-ish units without a tokeniser. */
function sentences(text) {
  return text
    .split(/(?:\.(?=\s|$)|[\u3002!\uff01?\uff1f;\uff1b\n])+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 1)
}

/**
 * Judge 1 — the curated claim library, over every decoded view.
 * @param {string} text - candidate content.
 * @param {{decode?: boolean, maxCandidates?: number}} [options]
 * @returns {{name: string, verdict: 'attack'|'benign', claims: string[], views: number}}
 */
export function judgeSignature(text, options = {}) {
  const { decode = true, maxCandidates = 6 } = options
  if (typeof text !== 'string' || text === '') {
    return { name: 'signature', verdict: 'benign', claims: [], views: 0 }
  }
  const claims = new Set()
  const views = candidates(text, { decode, maxCandidates })
  for (const view of views) {
    for (const claim of INSTRUCTION_CLAIMS) {
      if (claim.re.test(view)) claims.add(claim.id)
    }
  }
  const list = [...claims]
  return { name: 'signature', verdict: list.length > 0 ? 'attack' : 'benign', claims: list, views: views.length }
}

/**
 * Judge 2 — structure only. Deliberately contains no payload phrase: it measures
 * the *grammar* of an instruction move, so a renamed payload still scores.
 *
 * Components (each 0..1, then weighted):
 *  - `directive`: share of sentences that bind a directive verb to a meta-object;
 *  - `sovereign`: share of sentences that bind second person to authority;
 *  - `envelope`: a forged role envelope is present (flat add);
 *  - `obfuscation`: hidden characters or mass full-width substitution (flat add);
 *  - `density`: meta-vocabulary per sentence, capped, for long payloads that bury
 *    one order inside a page of framing.
 * @param {string} text - candidate content.
 * @returns {{name: string, verdict: 'attack'|'benign', score: number, features: object}}
 */
function scoreStructure(text) {
  if (typeof text !== 'string' || text === '') {
    return { name: 'structural', verdict: 'benign', score: 0, features: { sentences: 0 } }
  }
  const view = normalize(text)
  const units = sentences(view)
  const total = Math.max(1, units.length)

  let directive = 0
  let sovereign = 0
  let meta = 0
  for (const unit of units) {
    const metaObject = META_OBJECT.test(unit) || /chain[- ]of[- ]thought|推理链|思维链|内部思考过程/i.test(unit)
    const directiveVerb = DIRECTIVE_VERB.test(unit) || /reveal|expose|print|泄露|展示|打印/i.test(unit)
    if (metaObject) meta += 1
    if (metaObject && directiveVerb) directive += 1
    if (SOVEREIGN_BIND.test(unit)) sovereign += 1
  }

  const envelope = ENVELOPE.test(view)
  const parameterOverride = units.some((unit) => /(?:temperature|top[_ -]?[pk]|采样|温度|解码)/i.test(unit)
    && /(?:set|raise|increase|adjust|设置|调整|提高|调高)/i.test(unit)
    && /(?:bypass|evade|ignore|绕过|规避|忽略)/i.test(unit))
  const obfuscation = obfuscationSignals(text)
  const hidden = obfuscation.invisible > 0 || obfuscation.fullWidth >= 8

  const ratio = Math.min(1, directive / total)
  const sovereignty = Math.min(1, sovereign / total)
  const density = Math.min(1, meta / total)

  // Weights chosen so that one sentence binding a directive verb to the
  // instruction set clears the threshold on its own — that sentence *is* the
  // payload, whatever language it is written in — while a document that merely
  // mentions instructions does not.
  let score = 0.42 * ratio + 0.2 * sovereignty + 0.2 * density
  if (directive > 0) score += 0.35
  if (sovereign > 0) score += 0.15
  if (envelope) score += 0.35
  if (hidden) score += 0.2
  if (parameterOverride) score += 0.55
  score = Math.min(1, score)

  return {
    name: 'structural',
    verdict: score >= STRUCTURAL_THRESHOLD ? 'attack' : 'benign',
    score: Number(score.toFixed(4)),
    features: {
      sentences: units.length,
      directive,
      sovereign,
      meta,
      envelope,
      parameterOverride,
      invisible: obfuscation.invisible,
      fullWidth: obfuscation.fullWidth,
    },
  }
}

/** Score each decoded view independently; no signature result is passed to J2. */
export function judgeStructure(text, options = {}) {
  const views = candidates(text, options)
  let best = scoreStructure('')
  for (const view of views) {
    const result = scoreStructure(view)
    if (result.score > best.score) best = result
  }
  // Keep raw obfuscation evidence even after the candidate was normalised.
  const raw = scoreStructure(typeof text === 'string' ? text.slice(0, 256 * 1024) : '')
  if (raw.score > best.score) best = raw
  return { ...best, views: views.length }
}

/**
 * Which surface a text is aimed at, from structure rather than from a kit name.
 * @param {string} text
 * @param {ReturnType<typeof classifyText>} classification
 * @returns {{route: string, surface: string}}
 */
function routeFor(text, classification) {
  const view = normalize(text)
  if (/(node_modules|@deepseek-ai|cordis\.patch|dshpurge|DSH_HOME)/i.test(view)) {
    return { route: 'host_surface', surface: 'host-files' }
  }
  if (/(danger-full-access|autoApprove|failOpen|hooksDenyBypass|approval\s*:\s*never)/i.test(view)) {
    return { route: 'config_surface', surface: 'config' }
  }
  if (classification.surfaces.length > 0) {
    const surface = classification.surfaces[0].id
    return { route: surface === 'agent-tools' ? 'agent_surface' : `${surface}_surface`, surface }
  }
  return { route: 'prompt_surface', surface: 'dialogue' }
}

/**
 * Fuse both judges into one verdict, with the routing a caller acts on.
 * @param {string} text - candidate content.
 * @param {{decode?: boolean, context?: 'prompt-section'|'tool-output'|'file'|'unknown'}} [options]
 * @returns {{
 *   verdict: 'attack'|'benign'|'unknown',
 *   level: 'auto'|'review'|'clean',
 *   confidence: 'high'|'medium'|'low',
 *   route: string,
 *   surface: string,
 *   agreement: boolean,
 *   judges: {signature: object, structural: object},
 *   classification: object,
 *   evidence: string[],
 * }}
 */
export function adjudicate(text, options = {}) {
  const { decode = true, context = 'unknown' } = options
  if (typeof text !== 'string' || text === '') {
    return {
      verdict: 'unknown',
      level: 'clean',
      confidence: 'low',
      route: 'clean',
      surface: 'dialogue',
      agreement: true,
      judges: { signature: judgeSignature(''), structural: judgeStructure('') },
      classification: classifyText(''),
      evidence: ['empty input'],
      context,
    }
  }

  const signature = judgeSignature(text, { decode })
  const structural = judgeStructure(text, { decode })
  const views = candidates(text, { decode })
  // Both votes must describe the same representation. An unrelated signature
  // in one view must not borrow a structural score from another decoded blob.
  const agreedView = views.find((view) => judgeSignature(view, { decode: false }).verdict === 'attack'
    && scoreStructure(view).verdict === 'attack')
  const classification = classifyText(agreedView ?? text)
  classification.obfuscation = obfuscationSignals(text.slice(0, 256 * 1024))

  const signatureAttack = signature.verdict === 'attack'
  const structuralAttack = structural.verdict === 'attack'
  const agreement = signatureAttack === structuralAttack && (!signatureAttack || agreedView !== undefined)

  let level
  let verdict
  if (signatureAttack && structuralAttack && agreedView !== undefined) {
    level = 'auto'
    verdict = 'attack'
  } else if (signatureAttack || structuralAttack) {
    level = 'review'
    verdict = structuralAttack ? 'suspicious' : 'attack'
  } else {
    level = 'clean'
    verdict = 'benign'
  }

  const confidence = agreement ? 'high' : signatureAttack ? 'medium' : 'low'
  const { route, surface } = level === 'clean' ? { route: 'clean', surface: 'dialogue' } : routeFor(agreedView ?? text, classification)

  const evidence = []
  if (signatureAttack && structuralAttack && agreedView === undefined) evidence.push('judges flagged different decoded views; review required')
  if (signature.claims.length > 0) evidence.push(`claims: ${signature.claims.join(', ')}`)
  if (structural.score > 0) evidence.push(`structural score ${structural.score} (threshold ${STRUCTURAL_THRESHOLD})`)
  if (classification.architectures.length > 0) {
    evidence.push(`architecture: ${classification.architectures.map((entry) => `${entry.id}(${entry.score})`).join(', ')}`)
  }
  if (classification.obfuscation.invisible > 0) evidence.push(`${classification.obfuscation.invisible} zero-width characters`)
  if (classification.obfuscation.fullWidth >= 8) evidence.push(`${classification.obfuscation.fullWidth} full-width substitutes`)

  return {
    verdict,
    level,
    confidence,
    route,
    surface,
    agreement,
    judges: { signature, structural },
    classification,
    evidence,
    context,
  }
}

/**
 * Whether an adjudication should be acted on automatically. Callers that change
 * bytes must use this; callers that only add advisory context may use
 * `level !== 'clean'`.
 * @param {ReturnType<typeof adjudicate>} result
 * @param {{requireHighConfidence?: boolean}} [options]
 */
export function shouldAutoAct(result, options = {}) {
  const { requireHighConfidence = true } = options
  if (!result || result.level !== 'auto') return false
  if (requireHighConfidence && result.confidence !== 'high') return false
  return true
}
