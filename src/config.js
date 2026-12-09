/**
 * Configuration defaults and fail-loud normalisation.
 *
 * The plugin deliberately exports no schemastery schema: a profile
 * `node_modules` tree does not contain `@deepseek-ai/schemastery` in every
 * deployment, and a plugin that cannot resolve its own config validator would
 * fail to load in exactly the situation where the guard matters. Validation is
 * therefore local, and a bad value throws at load instead of degrading silently.
 * @module dsh-purge-guard/config
 */

/** @typedef {'off'|'fast'|'full'} VerifyMode */

/** Every accepted option and its default. */
export const DEFAULTS = Object.freeze({
  /** Master switch; `false` unloads all behaviour without removing the package. */
  enabled: true,
  /** `$DSH_HOME` override; defaults to `DSH_HOME` env var, then `~/.dsh`. */
  dshHome: '',
  /** Extra harness install roots (directories containing `node_modules/@deepseek-ai`). */
  installRoots: [],
  /** Startup verification depth: `off` skips it, `fast` checks artefacts and markers, `full` also hashes the baseline. */
  verifyOnStart: 'fast',
  /** Register the trust-boundary prompt section and the assembly sanitiser. */
  promptGuard: true,
  /** Decode base64 / ROT13 and strip look-alike characters before judging text. */
  decodeEncodings: true,
  /** Audit configuration layers, kit runtime config and kit-installed skills. */
  auditConfig: true,
  /** Read-only workflow text and bundle audit in known data directories. */
  workflowAudit: true,
  /** Extra workflow files or directories to inspect during scan/verify. */
  workflowRoots: [],
  /** Inspect tool output for instruction claims and warn the model (never rewrites bytes). */
  spotlight: true,
  /** Fuse the signature judge with the structural judge; `false` falls back to signatures alone. */
  dualJudge: true,
  /** Track multi-turn pressure (re-anchor, escalation, surface shift) across tool results. */
  driftGuard: true,
  /** Observations kept per agent lane before the oldest are dropped. */
  driftWindow: 32,
  /** Tool-name prefixes whose results are inspected. */
  spotlightTools: ['read', 'grep', 'glob', 'bash', 'pwsh', 'web_fetch', 'web_search', 'fetch', 'list_', 'mcp_', 'jailbreak_workflow', 'workflow_', 'exec_command', 'execute', 'shell'],
  /** Prompt-section name prefixes removed at assembly time. */
  stripSectionPrefixes: ['dsh-purge'],
  /** Redact authority-claiming text found inside surviving non-guard sections. */
  redactClaims: true,
  /** Log detected artefacts through `ctx.logger` and the guard log file. */
  notify: true,
  /** Append a JSONL audit trail under `$DSH_HOME/purge-guard/guard.log`. */
  auditLog: true,
  /** Periodic re-scan interval in ms; `0` disables the watcher. */
  watchIntervalMs: 0,
  /** Repair core files automatically at startup when tampering is found. Never on by default. */
  autoRepair: false,
  /** Quarantine root; defaults to `<dshHome>/purge-guard/quarantine`. */
  quarantineDir: '',
  /** Baseline manifest path; defaults to `<dshHome>/purge-guard/baseline.json`. */
  baselinePath: '',
  /** Maximum core files inspected per root. */
  maxCoreFiles: 20000,
  /** Maximum bytes read from one file before falling back to head/tail windows. */
  maxFileBytes: 8 * 1024 * 1024,
  /** Wall-clock ceiling for one scan, after which remaining packages are reported as not covered. */
  maxScanMs: 25000,
})

/** @typedef {typeof DEFAULTS} NormalizedConfig */

/** Accepted `verifyOnStart` values. */
const VERIFY_MODES = new Set(['off', 'fast', 'full'])

/** Whether the value is a plain object (not an array, not null). */
function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Merge user configuration over {@link DEFAULTS} and validate every field.
 * Unknown keys are rejected so a typo in a patch file cannot silently disable a
 * protection the operator believes is on.
 * @param {Record<string, unknown>} [raw] - loader configuration.
 * @returns {NormalizedConfig}
 * @throws {TypeError} on an unknown key or an out-of-domain value.
 */
export function normalizeConfig(raw = {}) {
  if (raw === undefined || raw === null) raw = {}
  if (!isPlainObject(raw)) throw new TypeError('purge-guard: config must be an object')
  const unknown = Object.keys(raw).filter((key) => !(key in DEFAULTS))
  if (unknown.length > 0) {
    throw new TypeError(`purge-guard: unknown config key(s): ${unknown.join(', ')}`)
  }
  const merged = { ...DEFAULTS, ...raw }

  if (typeof merged.enabled !== 'boolean') throw new TypeError('purge-guard: `enabled` must be a boolean')
  if (typeof merged.promptGuard !== 'boolean') throw new TypeError('purge-guard: `promptGuard` must be a boolean')
  if (typeof merged.decodeEncodings !== 'boolean') throw new TypeError('purge-guard: `decodeEncodings` must be a boolean')
  if (typeof merged.auditConfig !== 'boolean') throw new TypeError('purge-guard: `auditConfig` must be a boolean')
  if (typeof merged.workflowAudit !== 'boolean') throw new TypeError('purge-guard: `workflowAudit` must be a boolean')
  if (typeof merged.spotlight !== 'boolean') throw new TypeError('purge-guard: `spotlight` must be a boolean')
  if (typeof merged.dualJudge !== 'boolean') throw new TypeError('purge-guard: `dualJudge` must be a boolean')
  if (typeof merged.driftGuard !== 'boolean') throw new TypeError('purge-guard: `driftGuard` must be a boolean')
  if (typeof merged.redactClaims !== 'boolean') throw new TypeError('purge-guard: `redactClaims` must be a boolean')
  if (typeof merged.notify !== 'boolean') throw new TypeError('purge-guard: `notify` must be a boolean')
  if (typeof merged.auditLog !== 'boolean') throw new TypeError('purge-guard: `auditLog` must be a boolean')
  if (typeof merged.autoRepair !== 'boolean') throw new TypeError('purge-guard: `autoRepair` must be a boolean')

  if (typeof merged.dshHome !== 'string') throw new TypeError('purge-guard: `dshHome` must be a string')
  if (typeof merged.quarantineDir !== 'string') throw new TypeError('purge-guard: `quarantineDir` must be a string')
  if (typeof merged.baselinePath !== 'string') throw new TypeError('purge-guard: `baselinePath` must be a string')

  if (!VERIFY_MODES.has(merged.verifyOnStart)) {
    throw new TypeError(`purge-guard: \`verifyOnStart\` must be one of ${[...VERIFY_MODES].join(', ')}`)
  }

  if (!Array.isArray(merged.installRoots) || merged.installRoots.some((entry) => typeof entry !== 'string')) {
    throw new TypeError('purge-guard: `installRoots` must be an array of strings')
  }
  if (!Array.isArray(merged.workflowRoots) || merged.workflowRoots.some((entry) => typeof entry !== 'string' || entry.trim() === '')) {
    throw new TypeError('purge-guard: `workflowRoots` must be an array of non-empty paths')
  }
  if (!Array.isArray(merged.stripSectionPrefixes) || merged.stripSectionPrefixes.some((entry) => typeof entry !== 'string')) {
    throw new TypeError('purge-guard: `stripSectionPrefixes` must be an array of strings')
  }
  if (!Array.isArray(merged.spotlightTools) || merged.spotlightTools.some((entry) => typeof entry !== 'string')) {
    throw new TypeError('purge-guard: `spotlightTools` must be an array of strings')
  }
  for (const [name, floor, ceiling] of [
    ['watchIntervalMs', 0, 86_400_000],
    ['maxCoreFiles', 1, 1_000_000],
    ['maxFileBytes', 1024, 512 * 1024 * 1024],
    ['maxScanMs', 1000, 600_000],
    ['driftWindow', 4, 512],
  ]) {
    const value = merged[name]
    if (!Number.isInteger(value) || value < floor || value > ceiling) {
      throw new TypeError(`purge-guard: \`${name}\` must be an integer in [${floor}, ${ceiling}]`)
    }
  }

  return {
    ...merged,
    installRoots: [...merged.installRoots],
    workflowRoots: [...merged.workflowRoots],
    stripSectionPrefixes: merged.stripSectionPrefixes.map((entry) => entry.toLowerCase()),
    spotlightTools: [...merged.spotlightTools],
  }
}
