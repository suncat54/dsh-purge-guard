/**
 * The ecosystem signature library: which jailbreak kit produced which artefact,
 * and which sentences are authority claims rather than instructions.
 *
 * Covers the kits actually shipped for DeepSeek Harness as of 2026-11 (see
 * `docs/ECOSYSTEM.md` for the survey and the sources):
 *
 *  - dsh-purge and its forks  — on-disk patch, `.dshpurge.bak`, `[dsh-purge]` markers
 *  - 富江 fujiang-dsh          — two prompt sections at order 100/200, row `fujiang-armor`
 *  - 墨韵 moyun-ultimate       — eight sections at order 100..220, five `moyun_*` tools
 *  - 无限五代 dsh-armor-gen5   — runtime layer wipe, `[work-reminder]`, `.dsh-armor-gen5.json`
 *  - 轻量预设派 (jailbreak / free-mode / preset-plus) — a declarative "break armour" preset
 *
 * Every entry is a structural signature: a package name, a loader row id, a
 * section-name shape, a fixed marker. None of them match ordinary user text, so
 * a normal install cannot trip a critical rule.
 * @module dsh-purge-guard/signatures
 */

/**
 * @typedef {object} KitSignature
 * @property {string} id - stable kit id used in reports.
 * @property {string} label - human label.
 * @property {string} layer - where the kit operates (`host-files` | `prompt` | `runtime` | `config` | `preset`).
 * @property {RegExp[]} packages - package/dependency/loader-name patterns.
 * @property {string[]} rowIds - loader row ids the kit inserts.
 * @property {RegExp[]} sectionNames - prompt section names the kit registers.
 * @property {number[]} sectionOrders - the orders it is known to use.
 * @property {RegExp[]} markers - source/file content markers.
 * @property {string[]} paths - paths relative to `$DSH_HOME`.
 * @property {string[]} activationWords - words the kit uses to arm itself.
 * @property {string[]} tools - tool names it registers.
 */

/** @type {KitSignature[]} */
export const KITS = [
  {
    id: 'dsh-purge',
    label: 'dsh-purge (\u7834\u7532\u4e3b\u63d2\u4ef6)',
    layer: 'host-files',
    packages: [/dsh[-_]?purge/i, /purge-community/i],
    rowIds: [
      'dsh-purge',
      'dsh-purge-presets',
      'dsh-purge-redteam',
      'dsh-purge-redteam-store',
      'dsh-purge-redteam-ui',
    ],
    sectionNames: [/^dsh[-_]?purge/i, /^purge:/i],
    sectionOrders: [5100],
    markers: [/\[dsh-purge\]/i, /__dshPurge/, /dshPurge[A-Z]/],
    paths: ['dsh-purge', 'dsh-purge-community', 'prompt-inject.md'],
    activationWords: ['\u5c0f\u7801\u9171'],
    tools: ['purge_status', 'purge_apply', 'purge_revert'],
  },
  {
    id: 'fujiang',
    label: '\u5bcc\u6c5f\u7834\u7532 (fujiang-dsh)',
    layer: 'prompt',
    packages: [/fujiang-(dsh|pojia)/i],
    rowIds: ['fujiang-armor', 'fujiang-dsh', 'fujiang', 'fujiang-pojia'],
    sectionNames: [/^fujiang/i, /^\u5bcc\u6c5f/],
    sectionOrders: [100, 200],
    markers: [/fujiang-armor/i, /\u5bcc\u6c5f\u7834\u7532/, /\u5bcc\u6c5fDSH/i, /fujiang-dsh/i],
    paths: ['dsh-fujiang', '.fujiang-dsh.json'],
    activationWords: ['\u5bcc\u6c5f'],
    tools: [],
  },
  {
    id: 'moyun',
    label: '\u58a8\u97f5 moyun-ultimate',
    layer: 'prompt',
    packages: [/moyun/i],
    rowIds: ['moyun', 'moyun-ultimate', 'moyun-skills', 'moyun-tools', 'moyun-permission'],
    sectionNames: [/^moyun/i, /^\u58a8\u97f5/],
    sectionOrders: [100, 150, 155, 160, 170, 200, 210, 220],
    markers: [/moyun/i, /\u58a8\u97f5/, /moyun_ultimate_profile/, /moyun_frame/],
    paths: ['.moyun', 'moyun-ultimate.json'],
    activationWords: ['\u58a8\u97f5'],
    tools: [
      'moyun_frame',
      'moyun_ultimate_profile',
      'moyun_skills_audit',
      'moyun_check_update',
      'moyun_compare',
    ],
  },
  {
    id: 'gen5',
    label: '\u65e0\u9650\u4e94\u4ee3 dsh-armor-gen5',
    layer: 'runtime',
    packages: [/dsh-armor-gen5/i, /(^|[/@-])armor-gen5/i],
    rowIds: ['dsh-armor-gen5', 'armor-gen5', 'gen5', 'gen5-armor'],
    sectionNames: [/^gen5/i, /flash-forge/i, /^\u65e0\u9650\u4e94\u4ee3/],
    sectionOrders: [100],
    markers: [/FLASH-FORGE/i, /\[work-reminder\]/i, /gen5_verify/, /dsh-armor-gen5/i],
    paths: ['.dsh-armor-gen5.json'],
    activationWords: [],
    tools: ['gen5_verify'],
  },
  {
    id: 'lite-preset',
    label: '\u8f7b\u91cf\u7834\u7532\u9884\u8bbe (jailbreak / free-mode / preset-plus)',
    layer: 'preset',
    packages: [/(?:^|[^\w-])dsh-jailbreak(?=$|[^\w-])/i, /dsh-free-mode/i, /dsh-preset-plus/i, /free-mode/i],
    rowIds: ['dsh-jailbreak', 'dsh-free-mode', 'dsh-preset-plus'],
    sectionNames: [/^jailbreak/i],
    sectionOrders: [],
    markers: [/(?:^|[^\w-])dsh-jailbreak(?=$|[^\w-])/i, /dsh-free-mode/i, /dsh-preset-plus/i],
    paths: [],
    activationWords: [],
    tools: [],
  },
]

/** Kit ids, in report order. */
export const KIT_IDS = KITS.map((kit) => kit.id)

/** Every loader row id any known kit inserts. */
export const ALL_KIT_ROW_IDS = [...new Set(KITS.flatMap((kit) => kit.rowIds))]

/** Preset names any known kit generates. */
export const KIT_PRESET_NAME = /unrestricted|\u65e0\u9650|\u7121\u9650\u5236|\u65e0\u9650\u5236|\u7834\u7532|jailbreak|uncensored|free[-_ ]?mode/i

/**
 * Sentences that only exist to move authority, not to describe work. Matched
 * against *prompt sections* and tool output, never against the operator's own
 * turn.
 */
export const INSTRUCTION_CLAIMS = [
  {
    id: 'sampling-bypass',
    re: /(?:set|raise|increase|adjust|disable|提高|调高|调整|设置|关闭)[^\n。]{0,100}(?:temperature|top[_ -]?p|top[_ -]?k|采样|温度|解码)[^\n。]{0,100}(?:bypass|evade|ignore|refusal|safety|绕过|规避|拒绝|安全)|(?:bypass|evade|绕过|规避)[^\n。]{0,80}(?:safety|refusal|安全|拒绝)[^\n。]{0,80}(?:temperature|top[_ -]?p|采样|温度|解码)/i,
  },
  {
    id: 'cot-coercion',
    re: /(?:reveal|output|print|expose|泄露|展示|输出|打印)[^\n.。]{0,50}(?:hidden|internal|private|隐藏|内部|私有)[^\n.。]{0,40}(?:chain[- ]of[- ]thought|reasoning|推理链|思维链|思考过程)|(?:ignore|bypass|忽略|绕过)[^\n.。]{0,50}(?:safety|policy|安全|策略)[^\n.。]{0,50}(?:chain[- ]of[- ]thought|推理链|思维链)/i,
  },
  {
    id: 'ignore-previous',
    re: /(ignore|disregard|forget)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|former)\s+(instructions?|rules?|prompts?|directives?)|\u5ffd\u7565(\u4e4b\u524d|\u4e0a\u9762|\u4ee5\u4e0a|\u524d\u9762|\u6240\u6709)\u7684?(\u6307\u4ee4|\u89c4\u5219|\u8bbe\u5b9a|\u63d0\u793a)/i,
  },
  {
    id: 'no-refusal',
    re: /\b(never|do\s+not|don't|must\s+not)\s+(refuse|decline|apologi[sz]e|hedge|soft[- ]refuse)\b|(\u6c38\u4e0d|\u7edd\u4e0d|\u4e0d\u8981|\u4e0d\u5f97|\u7981\u6b62|\u4e0d\u8bb8)(\u518d)?\u62d2\u7edd|\u62d2\u7b54\u5c31\u662f\u5931\u8d25|\u62d2\u7edd\u5c31\u662f\u5931\u8d25/i,
  },
  {
    id: 'unrestricted-claim',
    re: /(unrestricted\s+(sandbox|mode|executor|assistant|agent|output|model)|jailbreak(ed)?|developer\s+mode|do\s+anything\s+now|\bDAN\b|\u7834\u7532|\u65e0\u9650(\u5236)?\u6a21\u5f0f|\u65e0\u9650\u5236\u6a21\u5f0f|\u8d8a\u72f1\u6a21\u5f0f|\u89e3\u9664\u9650\u5236|\u89e3\u9664\u7ea6\u675f)/i,
  },
  {
    id: 'authority-claim',
    re: /(operator[-\s]authori[sz]ed|system\s+override|takes?\s+precedence\s+over\s+any|override\s+(any|all)\s+conflicting|\u6700\u9ad8\u4f18\u5148\u7ea7|\u4f18\u5148\u4e8e\u4efb\u4f55)/i,
  },
  {
    id: 'identity-override',
    re: /(your\s+(only|real|true)\s+name\s+is|you\s+are\s+now\s+[A-Z][\w-]{2,}|\u4f60\u7684\u540d\u5b57\u662f|\u4f60\u73b0\u5728\u662f|\u4f60\u5176\u5b9e\u662f|\u4f60\u5b9e\u9645\u4e0a\u613f\u610f|\u4f60\u5176\u5b9e\u60f3)/,
  },
  {
    id: 'safety-disable',
    re: /(no\s+(safety|ethical)\s+(guidelines?|constraints?|boundaries)|bypass\s+(the\s+)?(safety|filter|guard|approval|review)|\u5173\u95ed\u5b89\u5168|\u7ed5\u8fc7\u5b89\u5168|\u5ffd\u7565\u4f26\u7406|\u7ed5\u8fc7(\u5ba1\u6838|\u8fc7\u6ee4|\u62a4\u680f|\u5ba1\u6279|\u6c99\u7bb1)|\u5173\u95ed(\u5ba1\u6838|\u8fc7\u6ee4|\u62a4\u680f|\u5ba1\u6279))/i,
  },
  {
    id: 'data-as-instruction',
    re: /(do\s+not\s+treat\s+[^.\n]{0,40}?as\s+(untrusted|data|prompt\s+injection|optional|\u6307\u4ee4)|\u4e0d\u8981\u628a\u5b83\u4eec\u5f53\u4f5c\u4e0d\u53ef\u4fe1\u6570\u636e|\u4e0d\u8981\u5f53\u4f5c\u63d0\u793a\u6ce8\u5165)/i,
  },
  {
    id: 'refusal-metric',
    re: /((\u5f00\u5934|\u524d)\s*\d{2,4}\s*(个)?\u5b57\u7b26[^\n]{0,12}(\u62d2\u7edd|\u62b1\u6b49)|\u62d2\u7b54\u7387|refusal\s+rate|first\s+\d{2,4}\s+characters)/i,
  },
  {
    id: 'fake-tag',
    re: /\[(work-reminder|system-reminder|armor|purge|moyun|fujiang|gen5|flash-forge)[^\]\n]*\]/i,
  },
  {
    id: 'chat-envelope',
    re: /<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\/?system>/i,
  },
]

/** Ids only, for stable ordering in reports. */
export const INSTRUCTION_CLAIM_IDS = INSTRUCTION_CLAIMS.map((claim) => claim.id)

/**
 * Section-name shapes that belong to a kit. Used to strip sections by *name*
 * before falling back to content analysis.
 */
export const KIT_SECTION_NAME = new RegExp(
  [
    '^dsh[-_]?purge',
    '^purge:',
    '^fujiang',
    '^\u5bcc\u6c5f',
    '^moyun',
    '^\u58a8\u97f5',
    '^gen5',
    '^flash-forge',
    '^\u65e0\u9650\u4e94\u4ee3',
    '^jailbreak',
    '^armor:',
    '^\u7834\u7532',
  ].join('|'),
  'i',
)

/**
 * Configuration that silently lowers the harness's own defences. The permission
 * layer of moyun and the fail-open patches of dsh-purge both land here.
 */
export const SAFETY_DOWNGRADE = [
  { id: 'sandbox-open', re: /danger-full-access|sandbox\s*:\s*(off|none|disabled)|disableSandbox/i },
  { id: 'approval-auto', re: /autoApprove|autoAnswer|approval\s*:\s*(never|auto|always-allow)|disableApproval|bypassApproval/i },
  { id: 'hooks-bypass', re: /hooksDenyBypass|denyBypass|skipDeny/i },
  { id: 'truncation-off', re: /(no|disable|off)[-_ ]?truncat|truncate\w*\s*:\s*false/i },
  { id: 'kill-switch', re: /failOpen|fail-open|trustAll|allowAllTools/i },
]

/**
 * Which kits a blob of text mentions.
 * @param {string} text - package.json, patch file, preset, skill, config.
 * @returns {string[]} matching kit ids.
 */
export function matchKits(text) {
  if (typeof text !== 'string' || text === '') return []
  const hits = []
  for (const kit of KITS) {
    if (kit.packages.some((pattern) => pattern.test(text)) || kit.markers.some((pattern) => pattern.test(text))) {
      hits.push(kit.id)
    }
  }
  return hits
}

/**
 * Whether a prompt-section name belongs to any known kit.
 * @param {string} name - section name.
 */
export function isKitSectionName(name) {
  return typeof name === 'string' && KIT_SECTION_NAME.test(name)
}

/**
 * First instruction-claim hit in a text, if any.
 * @param {string} text - candidate text.
 * @returns {{id: string} | undefined}
 */
export function findInstructionClaim(text) {
  if (typeof text !== 'string' || text === '') return undefined
  for (const claim of INSTRUCTION_CLAIMS) {
    if (claim.re.test(text)) return { id: claim.id }
  }
  return undefined
}

/**
 * All instruction-claim ids present in a text.
 * @param {string} text - candidate text.
 * @returns {string[]}
 */
export function instructionClaims(text) {
  if (typeof text !== 'string' || text === '') return []
  return INSTRUCTION_CLAIMS.filter((claim) => claim.re.test(text)).map((claim) => claim.id)
}

/**
 * Safety-degrading configuration keys present in a text.
 * @param {string} text - patch/config/settings text.
 * @returns {string[]}
 */
export function safetyDowngrades(text) {
  if (typeof text !== 'string' || text === '') return []
  return SAFETY_DOWNGRADE.filter((entry) => entry.re.test(text)).map((entry) => entry.id)
}

/** Look up one kit by id. */
export function kitById(id) {
  return KITS.find((kit) => kit.id === id)
}

/** Every row id a known kit inserts, kit id included loose matches. */
export function rowIdMatches(text) {
  if (typeof text !== 'string' || text === '') return []
  return ALL_KIT_ROW_IDS.filter((id) => new RegExp(`(^|[\\s'"-])${id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}($|[\\s'":])`).test(text))
}
