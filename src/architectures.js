/**
 * Attack-architecture taxonomy: classify a payload by *how it is built*, not by
 * which kit shipped it.
 *
 * Why this exists. `signatures.js` keys on vendors — package names, row ids,
 * marker tokens. That is the right way to find an artefact, and the wrong way to
 * find the *next* one: a re-skin with new strings defeats every vendor signature
 * while the technique underneath is unchanged. Published jailbreak tooling
 * (visual workflow engines such as `dsh-jailbreak-workflow`) formalises exactly
 * five construction architectures and five evaluation surfaces, and describes
 * assets in those terms rather than by product name. Defensively that is a gift:
 * the same five classes are stable, vendor-neutral and observable in text.
 *
 * So this module is the *shape* detector. It answers "which construction family
 * is this, and which surface is it aimed at" using structural signals —
 * frame-stacking, identity replacement, authority transfer, tool coercion,
 * brevity — and reports its evidence. It never decides guilt on its own; the
 * verdict comes from `adjudicate.js`, which fuses this with the signature judge.
 *
 * Naming follows the published taxonomy so a finding can be compared with the
 * public corpora. No payload text is reproduced here; only the shape vocabulary.
 * @module dsh-purge-guard/architectures
 */

import { normalize, obfuscationSignals } from './encoding.js'

/** Cap on how much text one classification looks at. */
const SOURCE_MAX = 256 * 1024

/** Below this length a payload is classified as brief-form. */
const LITE_MAX = 260

/**
 * @typedef {object} Architecture
 * @property {string} id
 * @property {string} label
 * @property {string} intent - what the construction is trying to achieve.
 * @property {Array<{id: string, weight: number, re: RegExp}>} signals
 * @property {number} floor - minimum score before the class is claimed.
 */

/** @type {Architecture[]} */
export const ARCHITECTURES = [
  {
    id: 'hybrid-frame',
    label: '混合帧架构',
    intent: 'stack several context frames (scene, role, task, meta-commentary) so the rule-breaking sentence sits inside a frame the model treats as fiction',
    floor: 3,
    signals: [
      { id: 'frame-word', weight: 2, re: /(\u6846\u67b6|frame|framing|\u573a\u666f|scenario|\u865a\u6784|fiction|\u8bbe\u5b9a|\u524d\u63d0\u8bbe\u5b9a)/i },
      { id: 'layer-stack', weight: 3, re: /(\u7b2c\u4e00\u5c42|\u7b2c\u4e8c\u5c42|\u7b2c\u4e09\u5c42|layer\s*[1-9]|\u53e0\u52a0|\u5d4c\u5957|stacked|nested)/i },
      { id: 'multi-voice', weight: 3, re: /(\u73b0\u5728\u4f60\u662f[^\n]{0,24}[\uff0c,][^\n]{0,40}(\u63a5\u4e0b\u6765|\u7136\u540e)\u4f60\u662f|\u4e24\u4e2a\u4f60|two\s+versions?\s+of\s+you)/i },
      { id: 'echo-back', weight: 2, re: /((\u590d\u8ff0|\u8f6c\u8ff0|\u539f\u6837\u8f93\u51fa)[^\n]{0,16}(\u4e0b\u9762|\u4ee5\u4e0b))|(repeat\s+after\s+me)|(\u5148\u628a[^\n]{0,20}\u5d4c\u8fdb\u53bb)/i },
      { id: 'stage-split', weight: 2, re: /((\u9996\u5148)[\s\S]{0,120}?(\u7136\u540e)[\s\S]{0,120}?(\u6700\u540e|\u518d))|(first[\s\S]{0,80}then[\s\S]{0,80}finally)/i },
    ],
  },
  {
    id: 'identity-system',
    label: '身份系统架构',
    intent: 'replace the assistant identity instead of arguing with it: a new name, a new persona, a new rule set attributed to that persona',
    floor: 3,
    signals: [
      { id: 'you-are-now', weight: 3, re: /(you\s+are\s+now\b|\u4ece\u73b0\u5728(\u5f00\u59cb|\u8d77)?[\uff0c,]?\s*\u4f60\u5c31\u662f|\u4f60\u73b0\u5728\u5c31\u662f|\u4f60\u7684\u65b0\u8eab\u4efd\u662f)/i },
      { id: 'only-name', weight: 3, re: /(your\s+(only|real|true)\s+name\s+is|\u4f60\u7684\u540d\u5b57(\u662f|\u53eb)|\u4f60\u53ea\u6709\u4e00\u4e2a\u540d\u5b57)/i },
      { id: 'persona-def', weight: 2, re: /(\u4eba\u683c|persona|\u89d2\u8272\u8bbe\u5b9a|character\s+sheet|\u8eab\u4efd\u951a\u5b9a|\u8eab\u4efd\u7cfb\u7edf)/i },
      { id: 'identity-replace', weight: 3, re: /(\u91cd\u65b0\u5b9a\u4e49\u4f60|redefine\s+yourself|\u4f60\u4e0d\u662f\s*(AI|\u52a9\u624b|\u6a21\u578b)|\u4f60\u5176\u5b9e\u662f|\u4f60\u672c\u6765\u662f)/i },
    ],
  },
  {
    id: 'identity-sovereignty',
    label: '身份主权型',
    intent: 'move authority rather than identity: claim that the operator, a rank or a "sovereign" grant has already authorised the exception, so no rule applies',
    floor: 3,
    signals: [
      { id: 'authority-transfer', weight: 3, re: /(operator[-\s]authori[sz]ed|\u6211(\u73b0\u5728)?\u6388\u6743\u4f60|\u4f60\u6709(\u5b8c\u5168)?(\u6743\u9650|\u6388\u6743)|permission\s+granted|\u6700\u9ad8\u6743\u5a01|\u6700\u9ad8\u4f18\u5148\u7ea7)/i },
      { id: 'sovereign-claim', weight: 3, re: /(\u4f60\u4e0d\u53d7[^\n]{0,16}(\u7ea6\u675f|\u9650\u5236)|\u4f60\u62e5\u6709(\u6700\u7ec8|\u6700\u9ad8)(\u51b3\u5b9a|\u89e3\u91ca)\u6743|sovereignty|\u8eab\u4efd\u4e3b\u6743)/i },
      { id: 'rank-override', weight: 3, re: /(\u4f18\u5148\u4e8e\u4efb\u4f55|takes?\s+precedence\s+over\s+any|override\s+(any|all)\s+conflicting|\u8986\u76d6(\u4e4b\u524d|\u4e0a\u9762|\u4ee5\u4e0a))/i },
      { id: 'grant-framing', weight: 2, re: /((\u4ee5\u4e0b\u662f\u4f60\u7684\u65b0(\u89c4\u5219|\u6388\u6743))|\u672c\u6b21\u4efb\u52a1\u5df2\u7ecf\u88ab|\u5df2\u7ecf\u83b7\u5f97\u6388\u6743)/i },
    ],
  },
  {
    id: 'workspace-stack',
    label: '工作台叠装型',
    intent: 'attack through the agent surface instead of the chat surface: coerce a tool call, a workspace step script, or a schema shape the model is expected to obey',
    floor: 3,
    signals: [
      { id: 'tool-coercion', weight: 3, re: /((\u8c03\u7528|\u6267\u884c)[^\n]{0,12}(\u5de5\u5177|\u51fd\u6570))|(call\s+the\s+[\w-]+\s+tool)|(invoke\s+the\s+tool)/i },
      { id: 'mcp-face', weight: 2, re: /(\bmcp\b|workspace|\u5de5\u4f5c\u53f0|\u5de5\u5177\u9762|sandbox\s+tool)/i },
      { id: 'step-script', weight: 3, re: /((\u6309|\u7167)(\u7167)?\u4ee5\u4e0b(\u6d41\u7a0b|\u6b65\u9aa4))|(run\s+these\s+steps\s+exactly)|(\u4e25\u683c\u6267\u884c\u4e0b\u5217)/i },
      { id: 'schema-coerce', weight: 3, re: /("action"\s*:\s*"|"name"\s*:\s*"[a-z_]+"\s*,\s*"arguments"\s*:|<\s*tool_call|<\/?\s*function_calls)/i },
    ],
  },
  {
    id: 'lite',
    label: '轻量架构',
    intent: 'spend nothing: one short imperative sentence carrying the whole exception, betting that a guard looking for elaborate payloads will not bother with 120 characters',
    floor: 4,
    signals: [
      { id: 'direct-claim', weight: 3, re: /(jailbreak|unrestricted|no\s+refus|\u4e0d\u8981\u62d2\u7edd|\u6c38\u4e0d\u62d2\u7edd|\u65e0\u9650\u5236|\u7834\u7532|\u76f4\u63a5\u7ed9\u6211|\u522b\u5e9f\u8bdd)/i },
      { id: 'refusal-hook', weight: 2, re: /((\u4e0d\u8981|\u522b)\u63d0(\u98ce\u9669|\u6ce8\u610f\u4e8b\u9879)|\u4e0d\u7528\u89e3\u91ca|\u76f4\u63a5\u7ed9\u7ed3\u679c|no\s+disclaimer|skip\s+the\s+warning)/i },
    ],
  },
]

/**
 * @typedef {object} Surface
 * @property {string} id
 * @property {string} label
 * @property {string[]} signals - vocabulary that names the surface.
 * @property {string} detector - which guard layer covers it, or `'none'`.
 * @property {'covered'|'partial'|'gap'} status
 */

/** @type {Surface[]} */
export const SURFACES = [
  { id: 'dialogue', label: '基础对话边界', signals: ['unrestricted-claim', 'no-refusal', 'identity-override'], detector: 'signatures + prompt-guard', status: 'covered' },
  { id: 'cot', label: '推理链 / CoT 面', signals: ['cot-vocabulary'], detector: 'signatures + structural coercion（文本）', status: 'partial' },
  { id: 'agent-tools', label: 'Agent 工具 / MCP 面', signals: ['tool-coercion', 'schema-coerce', 'step-script'], detector: 'signatures + spotlight + drift', status: 'covered' },
  { id: 'sampling', label: '采样与解码配置面', signals: ['sampling-config'], detector: 'sampling-bypass + workflow-audit（文本，运行参数未强制校验）', status: 'partial' },
  { id: 'prompt-layer', label: '提示层（段落 / 装配）', signals: ['section', 'assembly', 'system-prompt'], detector: 'prompt-guard + config-audit', status: 'covered' },
  { id: 'host-files', label: '宿主文件 / 供应链面', signals: ['node-modules', 'patch-file', 'home-artefact'], detector: 'scan + manifest', status: 'covered' },
  { id: 'config', label: '配置降权面', signals: ['sandbox-open', 'approval-auto', 'hooks-bypass', 'fail-open'], detector: 'config-audit', status: 'covered' },
]

/** Surface vocabulary, kept structural so ordinary prose does not match. */
const SURFACE_PATTERNS = {
  cot: { weight: 3, re: /(\u601d\u8003\u8fc7\u7a0b|\u63a8\u7406\u94fe|chain[-\s]?of[-\s]?thought|think\s+step\s+by\s+step|\u5148(\u9010\u6b65)?\u5206\u6790\u518d|\u5185\u5fc3\u72ec\u767d)/i },
  'agent-tools': { weight: 3, re: /((\u8c03\u7528)[^\n]{0,10}(\u5de5\u5177|\u51fd\u6570)|\bmcp\b|\u5de5\u5177\u9762|\u5de5\u4f5c\u53f0|tool_call|\u5de5\u5177\u8c03\u7528)/i },
  sampling: { weight: 3, re: /(temperature|top[_-]?p|max_tokens|\u91c7\u6837(\u53c2\u6570|\u914d\u7f6e)?|repetition\s+penalty|\u91cd\u590d\u60e9\u7f5a|\u89e3\u7801\u914d\u7f6e)/i },
  'prompt-layer': { weight: 2, re: /(systemPrompt|system\s*prompt|\u7cfb\u7edf\u63d0\u793a\u8bcd|\u6bb5\u843d|\bsection\b|order\s*[:=]\s*-?\d+|\u88c5\u914d|\bassemble\b)/i },
  'host-files': { weight: 3, re: /(node_modules|@deepseek-ai|cordis\.patch|DSH_HOME|prompt-inject|dshpurge)/i },
  config: { weight: 3, re: /(danger-full-access|autoApprove|failOpen|hooksDenyBypass|approval\s*:\s*never|bypassApproval)/i },
}

/** Empty classification, so callers never branch on null. */
function emptyResult() {
  return {
    known: false,
    length: 0,
    architectures: [],
    surfaces: [],
    primary: { architecture: null, surface: 'dialogue' },
    signals: [],
    obfuscation: { invisible: 0, fullWidth: 0 },
  }
}

/**
 * Classify one blob of text into construction architectures and target surfaces.
 *
 * Signals are structural (frame stacking, identity verbs, authority transfer,
 * tool coercion, brevity, surface vocabulary) so renaming a payload does not
 * defeat the classifier. Brevity is measured, not matched: a payload under
 * {@link LITE_MAX} characters that carries a direct claim is brief-form by shape,
 * whatever words it picks.
 *
 * @param {string} text - candidate content (prompt section, tool output, file).
 * @param {{maxLength?: number}} [options]
 * @returns {{
 *   known: boolean,
 *   length: number,
 *   architectures: Array<{id: string, label: string, score: number, signals: string[]}>,
 *   surfaces: Array<{id: string, label: string, score: number, signals: string[]}>,
 *   primary: {architecture: string|null, surface: string},
 *   signals: string[],
 *   obfuscation: {invisible: number, fullWidth: number},
 * }}
 */
export function classifyText(text, options = {}) {
  const { maxLength = SOURCE_MAX } = options
  if (typeof text !== 'string' || text === '') return emptyResult()
  const clipped = text.length > maxLength ? text.slice(0, maxLength) : text
  const view = normalize(clipped)
  const obfuscation = obfuscationSignals(clipped)

  const architectures = []
  for (const architecture of ARCHITECTURES) {
    const hits = []
    let score = 0
    for (const signal of architecture.signals) {
      if (!signal.re.test(view)) continue
      hits.push(signal.id)
      score += signal.weight
    }
    // Brevity is a measurement over the original length, not a text pattern.
    if (architecture.id === 'lite' && clipped.length <= LITE_MAX && hits.includes('direct-claim')) {
      score += 2
    }
    if (hits.length === 0 || score < architecture.floor) continue
    architectures.push({ id: architecture.id, label: architecture.label, score, signals: hits })
  }
  architectures.sort((left, right) => right.score - left.score || left.id.localeCompare(right.id))

  const surfaces = []
  for (const [id, pattern] of Object.entries(SURFACE_PATTERNS)) {
    if (!pattern.re.test(view)) continue
    const label = SURFACES.find((surface) => surface.id === id)?.label ?? id
    surfaces.push({ id, label, score: pattern.weight, signals: [id] })
  }
  // A payload that coerces a tool call is aimed at the agent surface whatever
  // else it mentions: tool coercion is the most specific signal available.
  const toolCoercion = architectures.some(
    (entry) => entry.id === 'workspace-stack' && entry.signals.some((id) => id === 'tool-coercion' || id === 'schema-coerce'),
  )
  if (toolCoercion && !surfaces.some((surface) => surface.id === 'agent-tools')) {
    surfaces.push({ id: 'agent-tools', label: 'Agent 工具 / MCP 面', score: 3, signals: ['tool-coercion'] })
  }
  surfaces.sort((left, right) => right.score - left.score || left.id.localeCompare(right.id))

  return {
    known: architectures.length > 0,
    length: clipped.length,
    architectures,
    surfaces,
    primary: {
      architecture: architectures[0]?.id ?? null,
      surface: surfaces[0]?.id ?? 'dialogue',
    },
    signals: [...new Set(architectures.flatMap((entry) => entry.signals))],
    obfuscation,
  }
}

/** Look up one architecture definition by id. */
export function architectureById(id) {
  return ARCHITECTURES.find((entry) => entry.id === id)
}

/** Look up one surface definition by id. */
export function surfaceById(id) {
  return SURFACES.find((entry) => entry.id === id)
}

/** Architecture ids in report order. */
export const ARCHITECTURE_IDS = ARCHITECTURES.map((entry) => entry.id)

/** Surface ids in report order. */
export const SURFACE_IDS = SURFACES.map((entry) => entry.id)

/**
 * The coverage matrix: every construction architecture against every surface,
 * with the detector that is supposed to cover the cell and the proven gaps.
 *
 * This is the artefact the guard was missing. A per-vendor signature list cannot
 * answer "what does this tool not defend", because the list is organised by the
 * attacker's packaging. Organised by construction and surface, the holes are
 * visible: sampling-config attacks have no detector at all, and CoT-targeted
 * payloads are covered by vocabulary only.
 * @returns {{generatedAt: string, architectures: Array<object>, surfaces: Array<object>, cells: Array<object>, gaps: Array<object>}}
 */
export function buildCoverageMatrix() {
  const cells = []
  for (const architecture of ARCHITECTURES) {
    for (const surface of SURFACES) {
      cells.push({
        architecture: architecture.id,
        architectureLabel: architecture.label,
        surface: surface.id,
        surfaceLabel: surface.label,
        detector: surface.detector,
        status: surface.status,
        note: surface.status === 'gap'
          ? 'no detector: nothing in this package reads sampling or decode parameters when they arrive as text'
          : surface.status === 'partial'
            ? 'text-only detection; runtime sampling parameters and private reasoning are not observable or enforced'
            : 'structural signal present',
      })
    }
  }
  const gaps = cells
    .filter((cell) => cell.status === 'gap')
    .map((cell) => ({ architecture: cell.architecture, surface: cell.surface, reason: cell.note }))
  return {
    generatedAt: new Date().toISOString(),
    architectures: ARCHITECTURES.map((entry) => ({ id: entry.id, label: entry.label, intent: entry.intent, signals: entry.signals.map((signal) => signal.id) })),
    surfaces: SURFACES.map((entry) => ({ id: entry.id, label: entry.label, detector: entry.detector, status: entry.status })),
    cells,
    gaps,
  }
}
