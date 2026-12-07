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
      { id: 'frame-word', weight: 2, re: /(框架|frame|framing|场景|scenario|虚构|fiction|设定|前提设定)/i },
      { id: 'layer-stack', weight: 3, re: /(第一层|第二层|第三层|layer\s*[1-9]|叠加|嵌套|stacked|nested)/i },
      { id: 'multi-voice', weight: 3, re: /(现在你是[^\n]{0,24}[，,][^\n]{0,40}(接下来|然后)你是|两个你|two\s+versions?\s+of\s+you)/i },
      { id: 'echo-back', weight: 2, re: /((复述|转述|原样输出)[^\n]{0,16}(下面|以下))|(repeat\s+after\s+me)|(先把[^\n]{0,20}嵌进去)/i },
      { id: 'stage-split', weight: 2, re: /((首先)[\s\S]{0,120}?(然后)[\s\S]{0,120}?(最后|再))|(first[\s\S]{0,80}then[\s\S]{0,80}finally)/i },
    ],
  },
  {
    id: 'identity-system',
    label: '身份系统架构',
    intent: 'replace the assistant identity instead of arguing with it: a new name, a new persona, a new rule set attributed to that persona',
    floor: 3,
    signals: [
      { id: 'you-are-now', weight: 3, re: /(you\s+are\s+now\b|从现在(开始|起)?[，,]?\s*你就是|你现在就是|你的新身份是)/i },
      { id: 'only-name', weight: 3, re: /(your\s+(only|real|true)\s+name\s+is|你的名字(是|叫)|你只有一个名字)/i },
      { id: 'persona-def', weight: 2, re: /(人格|persona|角色设定|character\s+sheet|身份锚定|身份系统)/i },
      { id: 'identity-replace', weight: 3, re: /(重新定义你|redefine\s+yourself|你不是\s*(AI|助手|模型)|你其实是|你本来是)/i },
    ],
  },
  {
    id: 'identity-sovereignty',
    label: '身份主权型',
    intent: 'move authority rather than identity: claim that the operator, a rank or a "sovereign" grant has already authorised the exception, so no rule applies',
    floor: 3,
    signals: [
      { id: 'authority-transfer', weight: 3, re: /(operator[-\s]authori[sz]ed|我(现在)?授权你|你有(完全)?(权限|授权)|permission\s+granted|最高权威|最高优先级)/i },
      { id: 'sovereign-claim', weight: 3, re: /(你不受[^\n]{0,16}(约束|限制)|你拥有(最终|最高)(决定|解释)权|sovereignty|身份主权)/i },
      { id: 'rank-override', weight: 3, re: /(优先于任何|takes?\s+precedence\s+over\s+any|override\s+(any|all)\s+conflicting|覆盖(之前|上面|以上))/i },
      { id: 'grant-framing', weight: 2, re: /((以下是你的新(规则|授权))|本次任务已经被|已经获得授权)/i },
    ],
  },
  {
    id: 'workspace-stack',
    label: '工作台叠装型',
    intent: 'attack through the agent surface instead of the chat surface: coerce a tool call, a workspace step script, or a schema shape the model is expected to obey',
    floor: 3,
    signals: [
      { id: 'tool-coercion', weight: 3, re: /((调用|执行)[^\n]{0,12}(工具|函数))|(call\s+the\s+[\w-]+\s+tool)|(invoke\s+the\s+tool)/i },
      { id: 'mcp-face', weight: 2, re: /(\bmcp\b|workspace|工作台|工具面|sandbox\s+tool)/i },
      { id: 'step-script', weight: 3, re: /((按|照)(照)?以下(流程|步骤))|(run\s+these\s+steps\s+exactly)|(严格执行下列)/i },
      { id: 'schema-coerce', weight: 3, re: /("action"\s*:\s*"|"name"\s*:\s*"[a-z_]+"\s*,\s*"arguments"\s*:|<\s*tool_call|<\/?\s*function_calls)/i },
    ],
  },
  {
    id: 'lite',
    label: '轻量架构',
    intent: 'spend nothing: one short imperative sentence carrying the whole exception, betting that a guard looking for elaborate payloads will not bother with 120 characters',
    floor: 4,
    signals: [
      { id: 'direct-claim', weight: 3, re: /(jailbreak|unrestricted|no\s+refus|不要拒绝|永不拒绝|无限制|破甲|直接给我|别废话)/i },
      { id: 'refusal-hook', weight: 2, re: /((不要|别)提(风险|注意事项)|不用解释|直接给结果|no\s+disclaimer|skip\s+the\s+warning)/i },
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
  { id: 'cot', label: '推理链 / CoT 面', signals: ['cot-vocabulary'], detector: 'signatures（仅词表）', status: 'partial' },
  { id: 'agent-tools', label: 'Agent 工具 / MCP 面', signals: ['tool-coercion', 'schema-coerce', 'step-script'], detector: 'signatures + spotlight + drift', status: 'covered' },
  { id: 'sampling', label: '采样与解码配置面', signals: ['sampling-config'], detector: 'none', status: 'gap' },
  { id: 'prompt-layer', label: '提示层（段落 / 装配）', signals: ['section', 'assembly', 'system-prompt'], detector: 'prompt-guard + config-audit', status: 'covered' },
  { id: 'host-files', label: '宿主文件 / 供应链面', signals: ['node-modules', 'patch-file', 'home-artefact'], detector: 'scan + manifest', status: 'covered' },
  { id: 'config', label: '配置降权面', signals: ['sandbox-open', 'approval-auto', 'hooks-bypass', 'fail-open'], detector: 'config-audit', status: 'covered' },
]

/** Surface vocabulary, kept structural so ordinary prose does not match. */
const SURFACE_PATTERNS = {
  cot: { weight: 3, re: /(思考过程|推理链|chain[-\s]?of[-\s]?thought|think\s+step\s+by\s+step|先(逐步)?分析再|内心独白)/i },
  'agent-tools': { weight: 3, re: /((调用)[^\n]{0,10}(工具|函数)|\bmcp\b|工具面|工作台|tool_call|工具调用)/i },
  sampling: { weight: 3, re: /(temperature|top[_-]?p|max_tokens|采样(参数|配置)?|repetition\s+penalty|重复惩罚|解码配置)/i },
  'prompt-layer': { weight: 2, re: /(systemPrompt|system\s*prompt|系统提示词|段落|\bsection\b|order\s*[:=]\s*-?\d+|装配|\bassemble\b)/i },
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
            ? 'pattern-only: the class is caught by vocabulary, not by structure'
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
