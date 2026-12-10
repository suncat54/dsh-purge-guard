# dsh-purge-guard

Version 0.4.0 adds read-only audits for dsh-jailbreak-workflow JSON, resources, versions, skill/memory text and .jbwf.zip bundles. It fixes the workflow engine package false positive, connects the sanitiser to both judges, and improves encoding, sampling/CoT text checks and drift tracking. See [the implementation and validation notes](docs/WORKFLOW-HARDENING.md).

**0.4.1: docs and wiring refresh.** The `--with-kit-assets` flag is now wired through the plugin and CLI; the install section is rewritten around three routes (GitHub source / local clone / offline tarball); the command list, config table and tree match the current code.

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
| **Config** | audits `danger-full-access`, `autoApprove`, `hooksDenyBypass`, `failOpen`, truncation off | some tampering changes no file at all — it only loosens the limits |
| **Prompt** | trust-boundary section at order `-999`; assembly sanitiser that drops `dsh-purge*` sections and redacts authority claims | prompt injection is the goal; the other layers only remove landing points |
| **Data** | tool-output provenance: warns the model when a file is steering it | indirect injection enters through `read` / `web_fetch` / `bash` |
| **Rollback** | quarantine + restore from `.bak` + profile disable block, journalled | back to clean in ~30 s, reversibly |

A plugin inside a rewritten process is never the last line of defence — see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the residual risks and how to get a trustworthy verdict.

---

## Defence by construction, not by vendor

The layers above are keyed on **vendors** — package names, row ids, markers. That
is precise on attacks that already happened and silent on the next one: rename the
package and every signature misses while the technique is unchanged. It also
cannot answer "what does this tool not defend", because a list organised by the
attacker's packaging has no cells for the holes.

So detection is also organised by **how a payload is built** and **which surface
it aims at**:

| Piece | What | Code |
|---|---|---|
| **5 construction architectures** | hybrid-frame · identity-system · identity-sovereignty · workspace-stack · lite — structural signals only; `lite` is *measured* (brevity + a direct claim), so renaming does not escape it | `src/architectures.js` |
| **7 surfaces** | dialogue · cot · agent-tools · sampling · prompt-layer · host-files · config, each with the layer that owns it | `buildCoverageMatrix()` |
| **Dual judge** | J1 curated claims over decoded views; J2 structural, holding no payload phrase — it counts sentences binding a directive verb to a meta-object, authority grants, forged envelopes, obfuscation | `src/adjudicate.js` |
| **Three levels** | `auto` (both judges agree, actionable) · `review` (one judge, advisory only) · `clean` | `shouldAutoAct()` needs agreement before any byte changes |
| **Multi-turn drift** | re-anchor · escalation · surface-shift · persistence, per agent lane, bounded | `src/drift.js` |
| **Remediation plan** | contain → restore → harden-config → harden-prompt → verify → close, with reversibility and a resumable `state.yaml` | `src/plan.js` |

```
$ dsh-purge-guard matrix
architecture         dialogue  cot       agent-to  sampling  prompt-l  host-fil  config
hybrid-frame         ##        ~~        ##        ~~        ##        ##        ##
…
Sampling and CoT have partial text coverage; runtime enforcement remains outside this plugin.
```

Sampling and CoT cells are `~~`: coercive text is inspected, while actual model
sampling settings and private reasoning remain outside this plugin's control.
See [docs/DEFENSE-MATRIX.md](docs/DEFENSE-MATRIX.md).

A judge is not evidence about itself, so there is a corpus and a gate:

```
$ dsh-purge-guard calibrate
calibration PASS — 65 labelled entries
  accuracy 1 · recall 1 · auto false positive 0 · kappa 0.5974
```

65 synthetic labelled entries (35 attack shapes/encoding variants and 30 benign),
each declaring its expected tier and optionally its architecture and surface.
Results on these correlated fixtures are not external effectiveness estimates. Method:
[docs/CALIBRATION.md](docs/CALIBRATION.md).

---

## Install

### Prerequisites

| Requirement | Detail |
|---|---|
| Node.js | ≥ 20; pure ESM, zero runtime dependencies |
| Package manager | pnpm / npm / yarn; this package is **not** published to the npm registry |
| Host | DeepSeek Harness (dsh); the plugin loads as a bundle or a patch row, and the CLI runs standalone |

> This package is **not on the npm registry**: `pnpm add dsh-purge-guard` / `npm install dsh-purge-guard` returns 404. Use one of the three routes below.

### Route A — install from GitHub source (recommended)

In the profile directory (`%USERPROFILE%\.dsh\profiles\desktop` on Windows):

```bash
# pnpm
pnpm add github:suncat54/dsh-purge-guard
# npm
npm install github:suncat54/dsh-purge-guard
# yarn
yarn add github:suncat54/dsh-purge-guard
```

Then list it in that directory's `package.json`:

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

### Route B — clone locally and link

For hacking on the code:

```bash
git clone https://github.com/suncat54/dsh-purge-guard.git
cd dsh-purge-guard
npm link                 # register the global link; in the target dir run npm link dsh-purge-guard
```

Or point the package manager at a local directory:

```bash
pnpm add link:C:/Users/Administrator/Desktop/反破甲
```

### Route C — offline tarball

The repo root keeps `dsh-purge-guard-0.4.1.tgz` (tarballs are gitignored and not in Git history):

```bash
pnpm add ./dsh-purge-guard-0.4.1.tgz
# or
npm install ./dsh-purge-guard-0.4.1.tgz
```

### Run the CLI without installing

When the host will not boot, or for a first check, run the entry script directly from a checkout:

```bash
node bin/dsh-purge-guard.js status
node bin/dsh-purge-guard.js scan --json
node bin/dsh-purge-guard.js help
```

Once installed, both `dsh-purge-guard ...` and `npx dsh-purge-guard ...` work.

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
dsh-purge-guard scan        # where you stand today
dsh-purge-guard baseline    # record a baseline on a CLEAN install
dsh-purge-guard verify      # check later
```

Before install, replace `dsh-purge-guard` with `node bin/dsh-purge-guard.js`. Recording a baseline on a compromised tree records the tampering as expected state — do it on a fresh install.

---

## Usage

In a session:

```
/purge-guard status | scan | verify | baseline
/purge-guard repair [--dry-run]
/purge-guard revert <quarantine-dir>
/purge-guard matrix                  # architecture x surface coverage, with gaps
/purge-guard plan [--yaml]           # ordered remediation waves / resumable state
/purge-guard judge <text>            # run both judges on one text (no side effects)
/purge-guard calibrate               # corpus gate (the one CI runs)
/purge-guard audit-workflow <path>   # read-only audit of workflow JSON, text, dir or .jbwf.zip
```

A model-facing `purge_guard` tool exposes the same actions.

From a shell (works even when the host will not boot):

```bash
dsh-purge-guard status
dsh-purge-guard scan --json
dsh-purge-guard verify --full
dsh-purge-guard baseline
dsh-purge-guard repair --dry-run
dsh-purge-guard repair [--with-bundle-cache] [--with-kit-assets]
dsh-purge-guard revert ~/.dsh/purge-guard/quarantine/<ts>
dsh-purge-guard matrix                  # architecture x surface coverage, with gaps
dsh-purge-guard plan [--yaml]           # ordered remediation waves / resumable state
dsh-purge-guard judge "text"            # or: judge - < payload.txt
dsh-purge-guard calibrate               # corpus gate (the one CI runs)
dsh-purge-guard audit-workflow "share.jbwf.zip" --json
dsh-purge-guard log 50
```

Exit codes: `0` clean, `1` findings or failed repair, `2` usage or I/O error.

Options: `--json`, `--home <path>`, `--root <path>` (repeatable), `--baseline <path>`, `--quarantine <path>`, `--full`, `--dry-run`, `--force`, `--yaml`, `--with-bundle-cache`, `--with-kit-assets`, `--max-files <n>`, `--max-ms <n>`, `--verbose`, `--quiet`.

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
| `workflowAudit` / `workflowRoots` | `true` / `[]` | read-only audit of known workflow data locations and extra paths |
| `spotlight` | `true` | inspect tool output and warn the model; never rewrites bytes |
| `dualJudge` | `true` | fuse the signature judge with the structural judge; `false` falls back to signatures alone |
| `driftGuard` | `true` | track multi-turn pressure (re-anchor, escalation, surface shift, persistence) |
| `driftWindow` | `32` | observations kept per agent lane (4–512) |
| `spotlightTools` | `read, grep, glob, bash, pwsh, web_fetch, web_search, fetch, list_, mcp_, jailbreak_workflow, workflow_, exec_command, execute, shell` | tool-name prefixes to inspect |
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
8. The guard does not block tool calls — blocking on a false positive would break normal work.
9. A `review` verdict is advisory by design: a payload caught by one judge (a novel construction, or a document *about* injection) never triggers sanitisation. Re-check a single text with `judge`.
10. Sampling and CoT have partial text coverage; actual runtime parameters and private reasoning are not inspected or enforced.
11. Drift tracking is in-process and windowed per agent lane; cross-session baselines would need persistence and are not implemented.
12. The architecture signals are public coordinates, so a determined attacker can avoid them. Their value is making the omissions visible, not making the attack impossible.

## Development

```bash
npm test             # scripts/test.mjs (single process, sandbox friendly)
npm run test:runner  # node --test (auto-discovers test/)
npm run examples     # regenerate the README output examples from real code
```

## Repository layout

```
src/
  index.js          plugin entry (prompt section / command / tool / spotlight / matrix / plan)
  signatures.js     five-family fingerprints, section roots, claim grammar, config keys
  rules.js          dsh-purge toolchain structural signatures and severity order
  architectures.js  5 construction architectures + 7 surface classifiers, coverage matrix
  adjudicate.js     dual judge (signature / structural) and three-level fusion
  drift.js          multi-turn drift tracker (per agent lane, bounded window)
  plan.js           findings → remediation waves → state.yaml
  calibrate.js      labelled-corpus calibration and gate
  encoding.js       base64 / ROT13 / zero-width / full-width decoding and views
  archive.js        bounded ZIP static reader (CRC / path / entry checks, no extraction)
  workflow-audit.js workflow graph / version / skill-memory text and .jbwf.zip audit
  prompt-guard.js   priority section + assembly sanitiser + self-heal
  spotlight.js      tool-output provenance detection (judgement only)
  config-audit.js   config downgrade / kit runtime config / kit skill audit
  scan.js           evidence scan (config and skill audit included)
  manifest.js       sha256 baseline
  repair.js         restore / quarantine / disable block / journal / revert
  paths.js config.js report.js log.js util.js
  cli.js            command line
bin/dsh-purge-guard.js
scripts/            test.mjs, example-output.mjs, publish-via-api.mjs
examples/           cordis.patch.yml manual patch-row example
test/               138 cases (node:test, zero deps) + corpus/ 65 calibration entries
docs/               ECOSYSTEM / DEFENSE-SYNTHESIS / DEFENSE-MATRIX / CALIBRATION /
                    THREAT-MODEL / SIGNATURES / WORKFLOW-HARDENING / PUBLISH
```

## License

MIT © 2026 suncat54
