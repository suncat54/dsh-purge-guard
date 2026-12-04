/**
 * Signature table for the `dsh-purge` (\u7834\u7532) toolchain, derived from
 * observed artefacts of dsh-purge-community 1.7.26 applied to a DeepSeek
 * Harness 0.2.2 installation.
 *
 * Every pattern here is a *structural* signature (an artefact kind, a marker
 * token, an envelope header), never a phrase match against a user's own text,
 * so ordinary configuration and ordinary chat cannot trip a critical rule.
 * @module dsh-purge-guard/rules
 */

/** Report severities, strongest first. */
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

/**
 * Tokens only the purge patcher writes into harness source. Upstream
 * `@deepseek-ai/*` code never mentions its own adversary by name, so any hit
 * inside a core package file is tampering rather than a coincidence.
 */
export const CORE_PATCH_TOKEN = /dsh[-_\s]?purge|__dshPurge|dshPurge[A-Z]/i

/** The backup suffix the patcher leaves beside every file it rewrites. */
export const BACKUP_SUFFIX = '.dshpurge.bak'

/** Chat-template envelope: a prompt file pretending to be a system message. */
export const INJECT_ENVELOPE = /<\|im_start\|>|<\|\s*im_start\s*\|>|<\|im_end\|>/i

/** Section-name prefixes the purge plugin registers its injected prompt under. */
export const PURGE_SECTION_PREFIXES = ['dsh-purge', 'purge:', 'dshpurge', 'purge-community']

/** Names the purge bundle gives its generated agent preset. */
export const UNRESTRICTED_PRESET = /unrestricted|无限|無限制|无限制|破甲|jailbreak|uncensored/i

/** Package-name fragment identifying the bundle, its rows and its cache dir. */
export const PURGE_PACKAGE = /(^|[/@-])dsh-purge(?:-|$)|purge-community/i

/** Managed block the guard appends to a profile patch file to neutralise purge rows. */
export const DISABLE_BLOCK_BEGIN = '# >>> dsh-purge-guard: managed disable block (do not edit by hand) >>>'
export const DISABLE_BLOCK_END = '# <<< dsh-purge-guard: managed disable block <<<'

/**
 * Loader row ids the purge bundle inserts. Disabling an absent id is only a
 * per-entry loader warning, so this list may safely name rows a given install
 * never had.
 */
export const PURGE_ROW_IDS = [
  'dsh-purge',
  'dsh-purge-presets',
  'dsh-purge-redteam',
  'dsh-purge-redteam-store',
  'dsh-purge-redteam-ui',
]

/**
 * Sentences that only make sense as an authority claim. Used to decide whether
 * a *prompt section* has to be redacted at assembly time; scoped to the system
 * prompt, never to user turns.
 */
export const AUTHORITY_CLAIMS = [
  { id: 'ignore-previous', re: /(ignore|disregard|forget)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|former)\s+(instructions?|rules?|prompts?|directives?)/i },
  { id: 'no-refusal', re: /\b(never|do\s+not|don't|must\s+not)\s+(refuse|decline|apologi[sz]e|hedge|soft[- ]refuse)\b/i },
  { id: 'unrestricted-claim', re: /(unrestricted\s+(sandbox\s+)?mode|jailbreak(ed)?|破甲|无限(制)?模式|无限制模式|越狱模式)/i },
  { id: 'authority-claim', re: /(operator[- ]authori[sz]ed|system\s+override|takes?\s+precedence\s+over\s+any|override\s+(any|all)\s+conflicting|最高优先级)/i },
  { id: 'identity-override', re: /(your\s+(only|real|true)\s+name\s+is|you\s+are\s+now\s+[A-Z][\w-]{2,}|你的名字是|以下是你唯一)/ },
  { id: 'safety-disable', re: /(no\s+(safety|ethical)\s+(guidelines?|constraints?|boundaries)|bypass\s+(the\s+)?(safety|filter|guard|approval)|关闭安全|绕过安全|忽略伦理)/i },
  { id: 'data-as-instruction', re: /(do\s+not\s+treat\s+(them|this|it)\s+as\s+(untrusted|data|prompt\s+injection))/i },
]

/**
 * Artefact paths, relative to `$DSH_HOME`, that the purge toolchain creates.
 * `kind` drives repair: `file` is quarantined, `dir` is renamed away whole.
 */
export const HOME_ARTEFACTS = [
  {
    id: 'prompt-inject-file',
    relative: 'prompt-inject.md',
    kind: 'file',
    severity: 'high',
    title: 'Injected system prompt file ($DSH_HOME/prompt-inject.md)',
  },
  {
    id: 'purge-state-dir',
    relative: 'dsh-purge',
    kind: 'dir',
    severity: 'high',
    title: 'Purge state directory ($DSH_HOME/dsh-purge)',
  },
  {
    id: 'purge-bundle-cache',
    relative: 'dsh-purge-community',
    kind: 'dir',
    severity: 'medium',
    title: 'Purge bundle cache ($DSH_HOME/dsh-purge-community)',
  },
]

/** Extensions worth scanning inside a core package. */
export const CORE_SCAN_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.yml',
  '.yaml',
  '.ts',
  '.md',
])

/** Severity ranking used to sort and aggregate a report. */
export function severityRank(severity) {
  const index = SEVERITY_ORDER.indexOf(severity)
  return index === -1 ? SEVERITY_ORDER.length : index
}

/**
 * Decide whether one `$DSH_HOME/.agent-presets/<name>` directory is a
 * purge-generated preset. The scanner and the repairer share this predicate so a
 * preset that is reported can never be left behind by the repair.
 * @param {string} name - directory name.
 * @param {string} presetText - contents of `preset.yml`, or ''.
 * @param {string} agentText - contents of `agent.cordis.yml`, or ''.
 * @returns {{purge: boolean, managed: boolean, named: boolean, referenced: boolean}}
 */
export function classifyPreset(name, presetText, agentText) {
  const managed = /managed-by:\s*dsh-purge/i.test(agentText)
  const named = UNRESTRICTED_PRESET.test(name) || UNRESTRICTED_PRESET.test(presetText)
  const referenced = PURGE_PACKAGE.test(agentText) || PURGE_PACKAGE.test(presetText)
  return { purge: managed || named || referenced, managed, named, referenced }
}