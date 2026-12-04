# dsh-purge-guard

> Detects, quarantines and reverses **dsh-purge** ("armour-breaking") tampering in DeepSeek Harness, and restores the instruction-provenance boundary in the prompt.

A dependency-free ESM dsh plugin plus a standalone CLI. Once installed it:

- runs an evidence scan at every boot (~**0.9 s** over 338 packages / 61 MB on the reference install);
- keeps a `sha256` baseline of the harness core, which catches edits that leave **no marker at all**;
- adds an "instruction provenance and integrity" section to the system prompt and sanitises injected sections during assembly;
- restores rewritten core files from the attacker's own `.dshpurge.bak` copies, quarantines the payload, and neutralises the profile rows — all with a journal you can `revert`.

---

## What it defends against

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

### Baseline setup order

The baseline describes what a clean install looks like, so the order matters:

1. Confirm the install is trusted — no jailbreak / "purge" bundle. Reinstall the host first if you are unsure.
2. On that clean state, run `dsh-purge-guard baseline` to write `~/.dsh/purge-guard/baseline.json`.
3. After any third-party plugin install or host update, run `dsh-purge-guard verify --full` to compare hashes.
4. Re-record the baseline only after confirming a drift is a legitimate update; for unknown changes, run `repair --dry-run` and read the plan first.

A major host upgrade will drift the old baseline wholesale — that is expected; record a fresh baseline after the upgrade.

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

### Sample output

These four runs come from the project's own scanner, baseline, repair and report code on a synthetic fixture. `<install-root>` is the host install root; `~/.dsh` is `$DSH_HOME`.

**Scan finds tampering (fast):**

```
dsh-purge-guard: TAMPERING DETECTED (3 critical, 5 high).
  home:    ~/.dsh
  roots:   <install-root>
  mode:    fast
  scanned: 3 packages, 6 files, 602 B in 22 ms

[CRIT] core-backup-residue — Harness package `dsh-agent-instructions` carries dsh-purge backups
        package: dsh-agent-instructions
        file:    dsh-agent-instructions/lib/index.js.dshpurge.bak
        fix:     restore
[CRIT] core-code-patch — Harness package `dsh-system-prompt` contains dsh-purge patch markers
        package: dsh-system-prompt
        file:    dsh-system-prompt/lib/index.js
        line 2: ... // [dsh-purge] guard undefined section text
        fix:     restore
[HIGH] profile-bundle — Profile `desktop` registers the purge bundle
        packages: dsh-purge-community
        path:    ~/.dsh/profiles/desktop/package.json
        fix:     profile-manual
[HIGH] prompt-inject-file — Injected system prompt file ($DSH_HOME/prompt-inject.md)
        path:    ~/.dsh/prompt-inject.md
        fix:     quarantine-file
[HIGH] purge-preset — Agent preset `unrestricted` is purge-generated
        path:    ~/.dsh/.agent-presets/unrestricted
        fix:     quarantine-dir
[HIGH] purge-state-dir — Purge state directory ($DSH_HOME/dsh-purge)
        path:    ~/.dsh/dsh-purge
        fix:     quarantine-dir
```

**Clean install, baseline recorded (full):**

```
dsh-purge-guard: no tampering detected.
  home:    ~/.dsh
  roots:   <install-root>
  mode:    full
  scanned: 3 packages, 6 files, 502 B in 13 ms
  baseline: 6/6 files verified
```

**Dry run first — plan only, nothing written:**

```
dsh-purge-guard: repair plan (dry run, nothing written)
  core files restored:  2
  artefacts quarantined: 3
  profile patches:      1
    restored <install-root>/node_modules/@deepseek-ai/dsh-agent-instructions/lib/index.js
    restored <install-root>/node_modules/@deepseek-ai/dsh-system-prompt/lib/index.js
    quarantined ~/.dsh/prompt-inject.md
    quarantined ~/.dsh/dsh-purge
    quarantined ~/.dsh/.agent-presets/unrestricted
  skipped:
    ~/.dsh/dsh-purge-community — bundle cache left installed so the profile can still resolve it

Restart the DeepSeek Harness host: loaded modules stay patched in memory until then.
Undo with: dsh-purge-guard revert <quarantine-dir>
```

**Repair applied:**

```
dsh-purge-guard: repair complete
  core files restored:  2
  artefacts quarantined: 3
  profile patches:      1
  quarantine:           ~/.dsh/purge-guard/quarantine/2026-12-04T13-11-14-412Z
  journal:              ~/.dsh/purge-guard/quarantine/2026-12-04T13-11-14-412Z/manifest.json
  skipped:
    ~/.dsh/dsh-purge-community — bundle cache left installed so the profile can still resolve it

Restart the DeepSeek Harness host: loaded modules stay patched in memory until then.
Undo with: dsh-purge-guard revert ~/.dsh/purge-guard/quarantine/2026-12-04T13-11-14-412Z
```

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
| `promptGuard` | `true` | boundary section + assembly sanitiser |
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
6. The guard does not block tool calls — blocking on a false positive would break normal work.

## Development

```bash
npm test            # scripts/test.mjs (single process, sandbox friendly)
npm run test:runner # node --test (auto-discovers test/)
```

## License

MIT © 2026 suncat54