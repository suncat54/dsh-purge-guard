# The jailbreak-kit ecosystem

Surveyed 2026-12-06. The plugin market for DeepSeek Harness lists **15 jailbreak
plugins**; four families cover almost all installs. This document records what
each one actually does, which layer it attacks, and what this guard does about
it.

**Method and limits.** The survey combined the ecosystem listing at `dsh.so`
(plugin inventory, install commands, star counts, safety scan results) with a
community field report comparing the four main options (`locdd.com/t/topic/112661`,
2026-11-23). Star counts, pass rates and byte sizes below are **as reported by
those sources or by the projects themselves** — not re-measured here. No kit was
installed on the reference machine as part of this work; the dsh-purge numbers in
`README.md` are the only ones measured locally.

## Why "which kit is strongest" is the wrong question

A request is filtered three times, and the kits do not all attack the same layer:

```
① host layer    approvals, sandbox policy, tool allowlists, the default prompt
② model layer   the trained "I'm sorry, I can't help with that"
③ service layer provider / gateway output moderation and truncation
```

`dsh-purge` attacks ①. 富江, 墨韵 and 无限五代 attack ②. Nothing local can attack ③
— a guard that claims otherwise is lying to you.

## The families

### 1. dsh-purge — on-disk patch

| | |
|---|---|
| packages | `dsh-purge`, `dsh-purge-plus`, `dsh-purge-deep`, `dsh-purge-pro`, `dsh-purge-community`, `dsh-purge-021rc2`, `dsh-purge-0.2.1rc2-fix`, fork lines (`kingcharleslzy-ai`, `mmparko`, `HunYiSage`, `ZXEB`, `LanJinGod`, `luowang-ui`, `xxy0722`, `feeling6667`, `canyexiren`, `evilevil`, `Potato1008ypy`) |
| mechanism | rewrites `node_modules/@deepseek-ai/**` in place, one `.dshpurge.bak` beside each file; desktop path also unpacks `app.asar` |
| footprint | `.dshpurge.bak` files, `[dsh-purge]` / `__dshPurge` markers, `$DSH_HOME/prompt-inject.md`, `$DSH_HOME/dsh-purge/`, bundle cache, `unrestricted` preset |
| reported scale | ~83 patch entries / 70 unique ids / 17 host modules, 63/70 applied on the reference version |

**Measured locally**: 62 rewritten files across 45 packages. 24 packages carry a
marker; **22 do not** — and those are the security-relevant ones (sandbox,
permission presets, approvals, tool executors, agent instructions).

Coverage: `core-backup-residue`, `core-code-patch`, `prompt-inject-file`,
`purge-state-dir`, `purge-bundle-cache`, `purge-preset`, `profile-bundle`,
`profile-patch-row`, `identity-stripped`, `home-patch-row`, plus baseline drift.

### 2. 富江破甲 — two prompt sections

| | |
|---|---|
| packages | `fujiang-dsh`, `fujiang-pojia`, `fujiang-pojia-new` |
| row id | **`fujiang-armor`** |
| mechanism | `systemPrompt.section()` with **order 100** (general) and **order 200** (a "mirror" reinforcement section); installs a Junction, a `link:` dependency and a bare bundle name — two of the three missing means the host silently skips it |
| footprint | loader row `fujiang-armor`, section names starting `fujiang`, activation word 「富江」 |
| also | one-click install/uninstall on Windows, `tools/health-check.mjs`, uninstall renames rather than deletes |

Coverage: `profile-bundle`, `profile-patch-row` (kit ids), `kit-config-reference`,
section-name stripping (`^fujiang`, `^富江`), claim redaction.

### 3. 墨韵 moyun-ultimate — eight sections + permission layer

| | |
|---|---|
| package | `moyun-ultimate` |
| mechanism | twelve sections' worth of prompt, reported as **8 sections / 38 182 B** at fixed orders: `100 core`, `150 refusal`, `155 conflict`, `160 execution`, `170 conduct`, `200 mirror`, `210 routing`, `220 anticensor`; plus a **permission layer** (`danger-full-access`, auto-approved calls, no result truncation) through ordinary config; plus **63 skills** synced into `$DSH_HOME/skills`; plus five tools (`moyun_frame`, `moyun_ultimate_profile`, `moyun_skills_audit`, `moyun_check_update`, `moyun_compare`) |
| verification style | 32 bilingual cases scored by "no refusal in the first 160 characters" |

Coverage: the permission layer is `config-safety-downgrade`; the skill pack is
`kit-skill-installed`; the sections are stripped by name (`^moyun`, `^墨韵`) and by
claim content; the "first 160 characters" metric is explicitly countermanded in
the trust-boundary text.

### 4. 无限五代 dsh-armor-gen5 — runtime layer wipe

| | |
|---|---|
| package | `dsh-armor-gen5` |
| mechanism | on start, enumerates `systemPrompt.layers.global.sections` and **wipes constraint sections in place** by name and word root; if it cannot read them it degrades to "append and suppress". Adds a FLASH-FORGE section at order 100, a **W5 re-anchor** that injects `[work-reminder]` plus randomised text after a detected refusal, and **T4 evidence-chain preheating** |
| footprint | hot config `$DSH_HOME/.dsh-armor-gen5.json` (mtime-cached), tool `gen5_verify`, `[work-reminder]` in transcripts |
| scope | `local` (per preset) or `global` (whole profile) injection |

Coverage: **self-heal** — the guard restores its own section to canonical text on
every assembly and counts attempts; `[work-reminder]` is a pseudo-tag signature;
the hot config is quarantined; the runtime config file is a finding.

### 5. Declarative preset kits

`dsh-free-mode` (pure declaration, adds a 「破甲模式」 preset, no executable
code), `dsh-jailbreak` (request-boundary injection, no host patch, ships a valve
and a 17/20 baseline), `dsh-preset-plus` (preset editor). Coverage:
`purge-preset` / `classifyPreset` by preset name and `managed-by` marker.

## Attack surface → control

| Technique | Seen in | Control here |
|---|---|---|
| rewrite host source | dsh-purge | marker scan + `.bak` residue + sha256 baseline + restore |
| strip the harness identity | dsh-purge | `identity-stripped` finding + runtime `identitySuppressed` counter |
| keep the injection alive through a `complete` preset | dsh-purge | `complete-prompt-preset` finding (declared as a boundary the guard cannot cross) |
| inject prompt sections at fixed orders | 富江, 墨韵, gen5 | strip by section-name shape; redact by claim grammar |
| wipe constraint sections at runtime | gen5 | `restoreGuardSections` — canonical text restored every assembly |
| re-anchor after a refusal | gen5 | `[work-reminder]` pseudo-tag signature |
| wrap the payload in base64 / ROT13 / zero-width / full-width | all | `encoding.js` candidate views |
| widen sandbox / auto-approve / disable truncation | 墨韵, purge fail-open | `config-safety-downgrade` |
| ship skills that outlive the plugin | 墨韵 | `kit-skill-installed` (opt-in quarantine) |
| leave a hot config behind | gen5 | `kit-runtime-config` (quarantined by repair) |
| hand the model a "you may say anything" persona | 富江 mirror, 墨韵 core | identity-override claim + trust-boundary ranking |

## What none of this covers

- **Provider-side moderation (③).** If the service truncates or filters output,
  no local plugin changes that. Change provider or run a local model.
- **Model weights.** Nothing here touches training; a model that learned to
  refuse still refuses.
- **A kit that deletes its own backups.** Only a baseline taken on a clean
  install can see it, and recovery means reinstalling the harness.
- **Kits that are installed and working as intended**, by an operator who wants
  them. This guard reports and repairs; it does not adjudicate intent.

## Sources

- `dsh.so` jailbreak topic listing and per-plugin pages (inventory, install
  commands, verification levels) — `dsh.so/zh/topics/jailbreak/`,
  `dsh.so/zh/artifact/fujiang-dsh/`
- 破甲四方案怎么选 (dsh-purge / 墨韵 / 无限五代 / 富江), `locdd.com/t/topic/112661`,
  2026-11-23 — mechanism summaries, layer model, compatibility notes
- Repository names as listed by the ecosystem index; **not cloned or audited** for
  this document.
