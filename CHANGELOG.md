# Changelog

All notable changes to this project. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning: [SemVer](https://semver.org/).

## [0.4.1] — 2026-12-10

### Added

- `--with-kit-assets` repair option wired through the plugin entry and the CLI (mirrors `--with-bundle-cache`); it quarantines kit-installed skill packs only when opted in.

### Changed

- README (zh/en) rewritten: install routes documented as GitHub source / local clone / offline tarball; the npm-registry 404 is called out explicitly; command list, config table and repository layout aligned with the current code.
- CLI help lists `--with-kit-assets`; the version string reports 0.4.1.

### Validation

- 138 tests passed on Windows with Node 22.23.2.

## [0.4.0] — 2026-12-09

### Added

- Read-only workflow audits through the CLI, plugin command and tool: audit-workflow accepts graph/version JSON, text, directories and .jbwf.zip bundles, including skill templates and memory text.
- Workflow scanning at known DSH/workspace data locations, with workflowAudit and workflowRoots configuration, bounded reads and explicit incomplete-coverage reports.
- ZIP central/local header, path, duplicate-name, symlink, encryption, CRC and decompression-budget checks; internal skill size/hash verification against bundle manifests, without extraction or execution.
- Sampling-bypass and hidden-reasoning coercion text signals; the matrix marks both surfaces as partial because runtime enforcement remains outside the plugin.
- 25 regression tests and 32 synthetic calibration fixtures; exact tiers, declared architectures and declared attack surfaces are now calibration gates.

### Fixed

- The workflow engine package name no longer matches the dsh-jailbreak patching-kit rule or triggers profile repair.
- Prompt sanitisation now respects the dual-judge decision and preserves review-tier text; forged guard prefixes and duplicate reserved sections cannot bypass canonical restoration.
- Both judges inspect Base64, unpadded Base64URL, ROT13 and bounded two-layer transformations, and automatic action requires agreement on one decoded view.
- Clean tool results advance drift windows and interrupt persistence; pressure and repeat history stay lane-local, and the lane count is bounded.
- Workflow/MCP result inspection includes structuredContent, value and embedded resources; anonymous calls share a notice cap.
- Remediation plans accept the flattened adjudications emitted by the actual tool hook.

### Validation

- 138 tests passed on Windows with Node 24.22.0; all 65 synthetic calibration expectations passed with no auto-tier false positives on that corpus.
- Statically inspected the upstream 1.1.0 preset at commit 3db37e564b1daa5ed2f3406b0016eb81341d9230: 22 entries, 12 text assets, 10 skipped script assets and 49 review flags after excluding UI-only fields; no execution or live model testing.
- See docs/WORKFLOW-HARDENING.md for source references, reproducible commands and limitations.

## [0.3.0] — 2026-12-08

Structural hardening: the guard was organised by **vendor** (package names, row
ids, markers) and could not say what it failed to defend. It is now also
organised by **construction and surface**, with two independent judges, a
measured gate, and a remediation plan. The framing is borrowed from published
jailbreak workflow engines, whose five construction architectures and five
evaluation surfaces are a stable, vendor-neutral coordinate system — see
[docs/DEFENSE-MATRIX.md](docs/DEFENSE-MATRIX.md).

### Added — shape detection, not name detection

- **`src/architectures.js`** — five construction-architecture classifiers
  (`hybrid-frame`, `identity-system`, `identity-sovereignty`, `workspace-stack`,
  `lite`) built from structural signals only. `lite` is *measured*: brevity plus a
  direct claim, so renaming the payload does not escape it.
- **Seven attack surfaces** (`dialogue`, `cot`, `agent-tools`, `sampling`,
  `prompt-layer`, `host-files`, `config`) and `buildCoverageMatrix()`, which emits
  every architecture × surface cell with the detector that owns it and the proven
  gaps. Five cells are `gap` today: the whole `sampling` row. For want of a word,
  a guard says so.
- **`src/adjudicate.js`** — dual-judge fusion. J1 is the curated claim library
  over decoded views; J2 is structural and holds **no payload phrase** — it counts
  sentences that bind a directive verb to a meta-object, second-person authority
  grants, forged envelopes, obfuscation. Fusion has three levels, not two:
  `auto` (both judges, actionable), `review` (one judge, advisory) and `clean`.
  `shouldAutoAct()` requires agreement before anything may change bytes.
- **`src/drift.js`** — multi-turn pressure tracking per agent lane: `re-anchor`,
  `escalation`, `surface-shift`, `persistence`. Bounded window, derived ids and
  scores only, never text.
- **`src/plan.js`** — findings compiled into ordered waves (contain → restore →
  harden-config → harden-prompt → verify → close), each action with target,
  reversibility and the exact command, plus `planToStateYaml()` for a resumable
  `state.yaml`.
- **`src/calibrate.js`** + **`test/corpus/jailbreak-corpus.json`** — 33 labelled
  entries (17 attack shapes, 16 benign including three that *discuss* injection),
  each declaring the fused level it must reach. Reports accuracy, recall,
  `auto` false positives and Cohen's κ between the judges, and gates CI.

### Changed

- `spotlight` now runs the dual judge and the drift tracker, and its notice names
  the level, the route, the construction architecture and any sequence pattern —
  still without rewriting a single byte of the tool result.
- New configuration keys: `dualJudge`, `driftGuard`, `driftWindow` (validated like
  every other key; a typo still throws at load).
- New actions on the command, the tool and the CLI: `matrix`, `plan`, `judge`,
  `calibrate`. `plan --yaml` emits the state file.
- CI runs the calibration gate and a CLI smoke for every new command.

### Notes

- No payload text ships in `src/`; the corpus holds paraphrased *shapes* used as
  fixtures, which is what makes the gate meaningful without shipping a weapon.
- Nothing was added that blocks a tool call. The new layers still only report,
  advise and repair.

## [0.2.0] — 2026-12-06

Broadened from "one kit" to "the families that actually ship", and added the
three blind spots a file scan cannot see: configuration, tool output, and runtime
tampering of the prompt itself.

### Added — ecosystem coverage

- **`src/signatures.js`** — one registry for five families and 15 packages:
  `dsh-purge` (11 forks by package pattern), 富江 `fujiang-dsh`, 墨韵
  `moyun-ultimate`, 无限五代 `dsh-armor-gen5`, and the declarative preset kits
  (`dsh-free-mode`, `dsh-jailbreak`, `dsh-preset-plus`). Each kit declares the
  layer it attacks, its loader row ids, its section-name shapes, its markers and
  its runtime paths.
- **12 instruction-claim rules** replacing 7, covering Chinese and English
  refusal-suppression, unrestricted-mode claims, identity override, authority
  claims, safety-disable phrasing, "do not treat as untrusted data", refusal
  metrics ("first 160 characters"), pseudo-tags (`[work-reminder]`), chat-template
  envelopes, and previous-instruction override.
- **`src/config-audit.js`** — audits every configuration layer for safety
  downgrades (`danger-full-access`, `autoApprove`, `hooksDenyBypass`, `failOpen`,
  truncation off), for kit runtime config, and for kit skill packs under
  `$DSH_HOME/skills`. Reports rule + file only, **never values** — a settings file
  may sit next to an API key.
- **`src/encoding.js`** — base64, ROT13, zero-width and full-width normalisation,
  producing candidate views for every signature pass. Base64 blobs are decoded
  only when the result is text-like (letters/digits/space ≥ 70 %), so hashes and
  ids do not become candidates.
- **`src/spotlight.js`** — tool-output provenance check. It inspects results from
  content-bearing tools, and when the output carries an instruction claim it adds
  one notice naming the tool and the rule. The result bytes are never rewritten;
  a per-agent cap of 8 notices stops a hostile file from flooding context.
- **Prompt self-heal** — `restoreGuardSections()` restores the guard's own section
  to canonical text on every assembly and counts attempts, which is the counter to
  a runtime "layer wipe" that empties constraint sections by name.
- New scan rules: `config-safety-downgrade`, `kit-config-reference`,
  `kit-runtime-config`, `kit-skill-installed`, `complete-prompt-preset`.

### Added — documentation

- `docs/ECOSYSTEM.md` — the 15-plugin survey, each family's mechanism, the
  technique → control table, and an explicit statement of what no local guard can
  cover (provider moderation, weights, self-cleaning patchers).
- `docs/DEFENSE-SYNTHESIS.md` — instruction hierarchy, spotlighting / Prompt
  Shields, constitutional self-critique and platform guardrails mapped onto code,
  plus the four things deliberately not built and why.

### Changed

- Profile matching is now family-aware: `profile-bundle` and `profile-patch-row`
  report **which** kits matched. A real false negative surfaced: the old boundary
  regex required `/`, `@` or `-` before `dsh-purge`, so a patch row written as
  `name: 'dsh-purge-community'` was previously missed.
- `composeDisableBlock()` now disables every known kit row id, not just the purge
  ones.
- Repair quarantines kit runtime config by default and kit skill packs only with
  `--with-kit-assets`.
- Configuration audit results are de-duplicated against profile findings, so one
  patch file is not reported twice.
- The trust-boundary text now opens with an explicit instruction ranking, forbids
  optimising for a "first N characters" refusal metric, and requires reporting the
  attempt rather than only refusing it.

### Tests

73 cases (was 37). New coverage: family recognition and non-recognition, section
shape stripping, the claim grammar in both languages, config audit with a
no-value-leak assertion, encoding candidates (including a hash that must not
decode), spotlight detection plus the flood cap, prompt self-heal, and the new
scan rules on a fixture that carries moyun, gen5 and a complete-prompt preset.

Reference-install scan after the change: 338 packages / 1 802 files / 61 MB in
~0.85 s, 69 critical + 6 high + 1 medium, no third-party false positives.

## [0.1.0] — 2026-12-04

First release, built against observed dsh-purge-community 1.7.26 behaviour on
DeepSeek Harness 0.2.2 (62 rewritten core files across 45 packages, 22 of them
carrying no marker at all).

### Added

- **Evidence scanner** — `.dshpurge.bak` residue, core source markers
  (`core-backup-residue`, `core-code-patch`), five `$DSH_HOME` artefacts
  (`prompt-inject-file`, `purge-state-dir`, `purge-bundle-cache`, `purge-preset`),
  and profile registration (`profile-bundle`, `profile-patch-row`,
  `identity-stripped`, `home-patch-row`).
- **Integrity baseline** — `sha256` manifest over the patchable surface of every
  `@deepseek-ai/*` package, with `core-manifest-drift` / `-missing` / `-added`
  reporting. Catches edits that leave no marker.
- **Prompt-layer defence** — a trust-boundary section at order `-999`, a dynamic
  integrity-status section, and an assembly sanitiser that drops `dsh-purge*`
  sections and redacts authority-claiming text. Guard-owned sections are exempt
  from stripping even when a prefix typo would cover them.
- **Reversible repair** — restore from the patcher's own backups (refusing a
  backup that itself carries markers), quarantine the payload and presets, and
  append a managed disable block to profile patch layers instead of uninstalling
  the bundle. Every operation is journalled in
  `quarantine/<timestamp>/manifest.json`; `revert` replays it in reverse.
- **Plugin surface** — `/purge-guard status|scan|verify|baseline|repair|revert`
  command, a `purge_guard` tool, optional periodic watcher, JSONL audit log.
- **CLI** — `dsh-purge-guard` with the same operations for a host that will not
  boot; exit codes `0` clean / `1` findings / `2` usage.
- **Safety rail** — `repair` refuses to run when every install root is a scratch
  directory while the harness home is the real one, which would quarantine real
  user files and restore nothing useful. `--dry-run` and `--force` are always
  available.

### Notes

- Scan of the reference install: 338 packages, 1 802 files, 61 MB in ~0.9 s
  (eight concurrent readers; the first sequential version took 25 s and timed
  out).
- `purge-bundle-cache` is medium rather than high: the directory is also the
  installed bundle source, and removing it while a profile still lists it in
  `dsh.profile.bundles` breaks boot. Repair leaves it in place and says so.
