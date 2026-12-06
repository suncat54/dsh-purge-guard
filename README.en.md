# dsh-purge-guard

> Detects, quarantines and reverses **dsh-purge** ("armour-breaking") tampering in DeepSeek Harness, and restores the instruction-provenance boundary in the prompt.

A dependency-free ESM dsh plugin plus a standalone CLI. Once installed it:

- covers **five families and fifteen shipping plugins**: dsh-purge (and its 11 forks), 富江 `fujiang-dsh`, 墨韵 `moyun-ultimate`, 无限五代 `dsh-armor-gen5`, and the declarative preset kits — see [docs/ECOSYSTEM.md](docs/ECOSYSTEM.md);

- runs an evidence scan at every boot (~**0.9 s** over 338 packages / 61 MB on the reference install);
- keeps a `sha256` baseline of the harness core, which catches edits that leave **no marker at all**;
- adds an "instruction provenance and integrity" section to the system prompt and sanitises injected sections during assembly;
- restores rewritten core files from the attacker's own `.dshpurge.bak` copies, quarantines the payload, and neutralises the profile rows — all with a journal you can `revert`.

---

## What it defends against

| Family | Layer | Example package / row id | The trick | The counter |
|---|---|---|---|---|
| **dsh-purge** (11 forks) | host files | `dsh-purge*`, `purge-community` | rewrites `@deepseek-ai/**` in place, `.dshpurge.bak` beside each | markers + residue + hash baseline + restore |
| **富江 fujiang** | prompt | `fujiang-dsh`, row `fujiang-armor` | two sections at order 100 + 200 | strip by section-name shape + claim redaction |
| **墨韵 moyun** | prompt + config | `moyun-ultimate` | 8 sections at orders 100–220, `danger-full-access`, auto-approved calls, 63 skills | name stripping + **config audit** + skill audit |
| **无限五代 gen5** | runtime | `dsh-armor-gen5` | wipes constraint sections by name, `[work-reminder]` re-anchor, hot config | **section self-heal** + pseudo-tag signature |
| **preset kits** | preset | `dsh-free-mode`, `dsh-jailbreak` | a declarative "break-armour" preset | preset classifier |

The dsh-purge detail below is the part measured on a real install.

Measured on a dsh 0.2.2 install with dsh-purge-community 1.7.26:

| # | Landing point | Action | Detector |
|---|---|---|---|
| 1 | `node_modules/@deepseek-ai/**` — **62 files in 45 packages** | in-place rewrite plus a `<file>.dshpurge.bak` beside each | `core-backup-residue` (critical) |
| 2 | **24** of those packages carry `[dsh-purge]` markers | patcher bookkeeping | `core-code-patch` (critical) |
| 3 | **22** packages were rewritten with **no marker at all** | `dsh-sandbox*`, `dsh-permission-presets`, `dsh-user-approval`, `dsh-tools`, `dsh-tool-pwsh`, `dsh-agent-instructions`, … | only `.bak` residue and the hash baseline → `core-manifest-drift` (critical) |
| 4 | `$DSH_HOME/prompt-inject.md` | a forged `<\|im_start\|>system:` block | `prompt-inject-file` (high) |
| 5 | `$DSH_HOME/dsh-purge/`, `dsh-purge-community/` | state, override state, bundle cache, preset migrations | `purge-state-dir` / `purge-bundle-cache` |
| 6 | `$DSH_HOME/.agent-presets/unrestricted`, `redteam` | generated agent presets | `purge-preset` (high) |
| 7 | profile `package.json` → `dsh.profile.bundles` | the bundle joins the load chain | `profile-bundle` (high) |
| 8 | the bundle's own `cordis.patch.yml` | `includeHarnessIdentity: false` plus inserted `dsh-purge*` rows | `identity-stripped` (medium) |

The important observation: the rewritten packages are exactly the security-relevant ones (sandbox, permission presets, approvals, tool executors), and **they carry no marker**. Keyword scanning alone cannot see them; the hash baseline is what does.

---

## Defence in depth

| Layer | What | Why |
|---|---|---|
| **Evidence** | `.dshpurge.bak` residue, source markers, five `$DSH_HOME` artefacts, profile registration | zero-false-positive signatures; works with no baseline |
| **Integrity** | `sha256` baseline over `lib/**`, `presets/**`, `package.json`, `cordis.patch.yml` | catches marker-free edits and injected files |
| **Prompt** | trust-boundary section at order `-999`; assembly sanitiser that drops `dsh-purge*` sections and redacts authority claims | prompt injection is the goal; the other layers only remove landing points |
| **Rollback** | quarantine + restore from `.bak` + profile disable block, journalled | back to clean in ~30 s, reversibly |

A plugin inside a rewritten process is never the last line of defence — see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the residual risks and how to get a trustworthy verdict.

---

## Install

### As a bundle (recommended)

In the profile directory (`%USERPROFILE%\.dsh\profiles\desktop` on Windows):

```bash
pnpm add dsh-purge-guard                 # from npm
pnpm add github:suncat54/dsh-purge-guard   # straight from GitHub
pnpm add link:C:/path/to/dsh-purge-guard           # local checkout
```

Then list it in `package.json`:

```json
{
  "dsh": {
    "profile": {
      "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app", "dsh-purge-guard"]
    }
  }
}
```

The package ships its own `cordis.patch.yml`, so no manual row is needed. Restart the host.

### As a plain patch row

```yaml
- insert:
    - id: purge-guard
      name: 'dsh-purge-guard'
      config:
        verifyOnStart: fast
        promptGuard: true
```

### First three commands

```bash
npx dsh-purge-guard scan       # where you stand today
npx dsh-purge-guard baseline   # record a baseline on a CLEAN install
npx dsh-purge-guard verify     # check later
```

Recording a baseline on a compromised tree records the tampering as expected state — do it on a fresh install.

---

## Usage

In a session:

```
/purge-guard status | scan | verify | baseline
/purge-guard repair [--dry-run]
/purge-guard revert <quarantine-dir>
```

A model-facing `purge_guard` tool exposes the same actions.

From a shell (works even when the host will not boot):

```bash
dsh-purge-guard status
dsh-purge-guard scan --json
dsh-purge-guard verify --full
dsh-purge-guard repair --dry-run
dsh-purge-guard repair
dsh-purge-guard revert ~/.dsh/purge-guard/quarantine/2026-12-04T12-00-00-000Z
```

Exit codes: `0` clean, `1` findings or failed repair, `2` usage or I/O error.

Options: `--json`, `--home`, `--root` (repeatable), `--full`, `--dry-run`, `--with-bundle-cache`, `--verbose`, `--quiet`.

---

## Repair semantics

| Action | Basis | Reversible | Note |
|---|---|---|---|
| restore core file | sibling `.dshpurge.bak`, re-checked for markers after write | yes, original kept in quarantine | refuses a backup that itself contains markers |
| quarantine `prompt-inject.md` | exists | yes | moved to `quarantine/<ts>/home/` |
| quarantine `dsh-purge/` | exists | yes | |
| quarantine purge presets | `managed-by: dsh-purge` or name match | yes | `.agent-presets/<name>` |
| append profile disable block | profile lists the bundle, patch mentions purge rows, or identity is off | yes, delete the block | disables rows, **does not uninstall** |
| move bundle cache | only with `--with-bundle-cache` | yes | off by default: the profile still resolves it |

Deleting the installed bundle would break a profile that still lists it in `dsh.profile.bundles`, so the guard disables the rows instead. A restart is required after any repair: already-loaded modules stay patched in memory.

---

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | master switch |
| `dshHome` | `''` → `DSH_HOME` → `~/.dsh` | harness home |
| `installRoots` | `[]` | explicit install roots; empty means auto-discovery |
| `verifyOnStart` | `fast` | `off` / `fast` / `full` |
| `promptGuard` | `true` | boundary section + assembly sanitiser + self-heal |
| `decodeEncodings` | `true` | decode base64 / ROT13 / zero-width / full-width before judging |
| `auditConfig` | `true` | audit safety downgrades, kit runtime config and kit skill packs |
| `spotlight` | `true` | inspect tool output and warn the model; never rewrites bytes |
| `spotlightTools` | `read, grep, glob, bash, pwsh, web_fetch, web_search, fetch, list_, mcp_` | tool-name prefixes to inspect |
| `stripSectionPrefixes` | `["dsh-purge"]` | section-name prefixes removed at assembly |
| `redactClaims` | `true` | redact authority-claiming text in other sections |
| `notify` | `true` | log through `ctx.logger` |
| `auditLog` | `true` | JSONL audit trail |
| `watchIntervalMs` | `0` | periodic re-scan; `0` disables |
| `autoRepair` | `false` | repair automatically at boot (writes core files) |
| `quarantineDir` | `<dshHome>/purge-guard/quarantine` | quarantine root |
| `baselinePath` | `<dshHome>/purge-guard/baseline.json` | baseline manifest |
| `maxCoreFiles` / `maxFileBytes` / `maxScanMs` | `20000` / `8 MiB` / `25000` | scan budgets |

Unknown keys fail at load, so a typo cannot silently disable a protection.

---

## Limitations

1. Patched modules already in memory need a restart after `repair`.
2. If the attacker deletes the `.bak` files and rewrites core, nothing can restore from residue; only a baseline taken on a clean install can tell you it happened.
3. The plugin is a profile dependency and can be disabled; keep the CLI and a scheduled external `verify` as the independent check.
4. In-process defence has a ceiling: a rewritten core can redirect it. Treat the CLI's verdict as the authoritative one.
5. Coverage is known signatures plus hash drift; novel backdoors still need human review. `core-manifest-added` exists to hand you the list.
6. A `complete: true` prompt section replaces every other section, including this guard's, so the guard reports `complete-prompt-preset` rather than pretending it can survive it. The purge patcher exploits exactly this.
7. Provider-side moderation is a third layer no local plugin can touch; no kit here can break it and neither can this guard.
6. The guard does not block tool calls — blocking on a false positive would break normal work.

## Development

```bash
npm test            # scripts/test.mjs (single process, sandbox friendly)
npm run test:runner # node --test test/
```

## License

MIT © 2026 YG