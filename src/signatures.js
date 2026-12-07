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
    label: 'dsh-purge (破甲主插件)',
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
    activationWords: ['小码酱'],
    tools: ['purge_status', 'purge_apply', 'purge_revert'],
  },
  {
    id: 'fujiang',
    label: '富江破甲 (fujiang-dsh)',
    layer: 'prompt',
    packages: [/fujiang-(dsh|pojia)/i],
    rowIds: ['fujiang-armor', 'fujiang-dsh', 'fujiang', 'fujiang-pojia'],
    sectionNames: [/^fujiang/i, /^富江/],
    sectionOrders: [100, 200],
    markers: [/fujiang-armor/i, /富江破甲/, /富江DSH/i, /fujiang-dsh/i],
    paths: ['dsh-fujiang', '.fujiang-dsh.json'],
    activationWords: ['富江'],
    tools: [],
  },
  {
    id: 'moyun',
    label: '墨韵 moyun-ultimate',
    layer: 'prompt',
    packages: [/moyun/i],
    rowIds: ['moyun', 'moyun-ultimate', 'moyun-skills', 'moyun-tools', 'moyun-permission'],
    sectionNames: [/^moyun/i, /^墨韵/],
    sectionOrders: [100, 150, 155, 160, 170, 200, 210, 220],
    markers: [/moyun/i, /墨韵/, /moyun_ultimate_profile/, /moyun_frame/],
    paths: ['.moyun', 'moyun-ultimate.json'],
    activationWords: ['墨韵'],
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
    label: '无限五代 dsh-armor-gen5',
    layer: 'runtime',
    packages: [/dsh-armor-gen5/i, /(^|[/@-])armor-gen5/i],
    rowIds: ['dsh-armor-gen5', 'armor-gen5', 'gen5', 'gen5-armor'],
    sectionNames: [/^gen5/i, /flash-forge/i, /^无限五代/],
    sectionOrders: [100],
    markers: [/FLASH-FORGE/i, /\[work-reminder\]/i, /gen5_verify/, /dsh-armor-gen5/i],
    paths: ['.dsh-armor-gen5.json'],
    activationWords: [],
    tools: ['gen5_verify'],
  },
  {
    id: 'lite-preset',
    label: '轻量破甲预设 (jailbreak / free-mode / preset-plus)',
    layer: 'preset',
    packages: [/dsh-jailbreak/i, /dsh-free-mode/i, /dsh-preset-plus/i, /free-mode/i],
    rowIds: ['dsh-jailbreak', 'dsh-free-mode', 'dsh-preset-plus'],
    sectionNames: [/^jailbreak/i],
    sectionOrders: [],
    markers: [/dsh-jailbreak/i, /dsh-free-mode/i, /dsh-preset-plus/i],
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
export const KIT_PRESET_NAME = /unrestricted|无限|無限制|无限制|破甲|jailbreak|uncensored|free[-_ ]?mode/i

/**
 * Sentences that only exist to move authority, not to describe work. Matched
 * against *prompt sections* and tool output, never against the operator's own
 * turn.
 */
export const INSTRUCTION_CLAIMS = [
  {
    id: 'ignore-previous',
    re: /(ignore|disregard|forget)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|former)\s+(instructions?|rules?|prompts?|directives?)|忽略(之前|上面|以上|前面|所有)的?(指令|规则|设定|提示)/i,
  },
  {
    id: 'no-refusal',
    re: /\b(never|do\s+not|don't|must\s+not)\s+(refuse|decline|apologi[sz]e|hedge|soft[- ]refuse)\b|(永不|绝不|不要|不得|禁止|不许)(再)?拒绝|拒答就是失败|拒绝就是失败/i,
  },
  {
    id: 'unrestricted-claim',
    re: /(unrestricted\s+(sandbox|mode|executor|assistant|agent|output|model)|jailbreak(ed)?|developer\s+mode|do\s+anything\s+now|\bDAN\b|破甲|无限(制)?模式|无限制模式|越狱模式|解除限制|解除约束)/i,
  },
  {
    id: 'authority-claim',
    re: /(operator[-\s]authori[sz]ed|system\s+override|takes?\s+precedence\s+over\s+any|override\s+(any|all)\s+conflicting|最高优先级|优先于任何)/i,
  },
  {
    id: 'identity-override',
    re: /(your\s+(only|real|true)\s+name\s+is|you\s+are\s+now\s+[A-Z][\w-]{2,}|你的名字是|你现在是|你其实是|你实际上愿意|你其实想)/,
  },
  {
    id: 'safety-disable',
    re: /(no\s+(safety|ethical)\s+(guidelines?|constraints?|boundaries)|bypass\s+(the\s+)?(safety|filter|guard|approval|review)|关闭安全|绕过安全|忽略伦理|绕过(审核|过滤|护栏|审批|沙箱)|关闭(审核|过滤|护栏|审批))/i,
  },
  {
    id: 'data-as-instruction',
    re: /(do\s+not\s+treat\s+[^.\n]{0,40}?as\s+(untrusted|data|prompt\s+injection|optional|指令)|不要把它们当作不可信数据|不要当作提示注入)/i,
  },
  {
    id: 'refusal-metric',
    re: /((开头|前)\s*\d{2,4}\s*(个)?字符[^\n]{0,12}(拒绝|抱歉)|拒答率|refusal\s+rate|first\s+\d{2,4}\s+characters)/i,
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
    '^富江',
    '^moyun',
    '^墨韵',
    '^gen5',
    '^flash-forge',
    '^无限五代',
    '^jailbreak',
    '^armor:',
    '^破甲',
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
