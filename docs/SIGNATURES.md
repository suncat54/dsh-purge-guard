# Detection signatures

Every rule, what it matches, what it can and cannot see, and the action `repair`
takes. `ruleId` is stable and appears verbatim in JSON reports, log lines and
command output.

## Core package rules

| ruleId | severity | matches | false-positive risk | repair |
|---|---|---|---|---|
| `core-backup-residue` | critical | a file ending `.dshpurge.bak` inside any `@deepseek-ai/<pkg>` | none unless another tool uses that exact suffix | restore from the backup, move the backup into quarantine |
| `core-code-patch` | critical | `dsh-purge` / `dshpurge` / `__dshPurge` / `dshPurge[A-Z]` anywhere in a patchable core file | essentially none: upstream core code never names its own adversarial tool | restore from the sibling `.bak` when present; otherwise reinstall |
| `core-manifest-drift` | critical | a baseline entry whose `sha256` no longer matches | a legitimate in-place harness update — re-record the baseline afterwards | restore from `.bak`; no `.bak` means reinstall |
| `core-manifest-missing` | high | a baseline entry absent from disk | a package the user removed deliberately | reinstall the harness |
| `core-manifest-added` | high | a file in the patchable surface that the baseline does not know | a hand-edited local patch | manual review; the report lists every path |

The patchable surface is `lib/**`, `presets/**`, `package.json` and
`cordis.patch.yml` of every package — the files a loader can execute or merge.
Locale data, READMEs and docs are excluded so an ordinary documentation edit
does not trip a critical rule.

## Harness-home rules

| ruleId | severity | matches | repair |
|---|---|---|---|
| `prompt-inject-file` | high | `$DSH_HOME/prompt-inject.md`; the finding records `size`, `sha256`, an `envelope` flag for `<\|im_start\|>` and a 200-char preview | quarantine the file |
| `purge-state-dir` | high | `$DSH_HOME/dsh-purge/` | quarantine the directory |
| `purge-bundle-cache` | medium | `$DSH_HOME/dsh-purge-community/` | left in place by default (the profile resolves it); `--with-bundle-cache` moves it |
| `purge-preset` | high | `.agent-presets/<name>` where the name or `preset.yml` matches `unrestricted\|无限\|无限制\|破甲\|jailbreak\|uncensored`, or `agent.cordis.yml` says `managed-by: dsh-purge`, or references the purge package | quarantine the directory |

A prompt file's *presence* is the signal, not its prose: the guard never greps a
user's own prompt library for forbidden words, so a legitimate `prompt-inject.md`
belonging to some other plugin is reported as an artefact to review, not judged.

## Profile rules

| ruleId | severity | matches | repair |
|---|---|---|---|
| `profile-bundle` | high (info once the disable block exists) | profile `package.json` `dsh.profile.bundles` or `dependencies` naming any known kit | append the disable block |
| `profile-patch-row` | high (info once disabled) | the profile patch file mentioning any known kit | append the disable block |
| `identity-stripped` | medium (info once disabled) | `includeHarnessIdentity: false` in a profile patch | the block re-enables it with `includeHarnessIdentity: true` |
| `home-patch-row` | medium | `$DSH_HOME/cordis.patch.yml` mentioning a kit | manual: the home patch layer is the user's own |
| `complete-prompt-preset` | medium | `complete: true` in a profile patch | manual |

`complete-prompt-preset` is a *declared boundary*, not a defect: a complete section
replaces every other section, so the guard cannot guarantee that its own policy
section survives assembly. The purge patcher exploits exactly that to keep its
injection alive through a complete preset.

## Configuration and asset rules

| ruleId | severity | matches | repair |
|---|---|---|---|
| `config-safety-downgrade` | high | `danger-full-access`, `autoApprove`, `hooksDenyBypass`, `failOpen`, truncation disabled — in any settings/profile/package layer | manual |
| `kit-config-reference` | medium | a configuration file naming a kit or a kit row id | manual |
| `kit-runtime-config` | medium | `KITS[].paths` runtime config, e.g. `.dsh-armor-gen5.json` | quarantine the file |
| `kit-skill-installed` | medium | a skill under `$DSH_HOME/skills` whose body matches a kit | quarantine with `--with-kit-assets` |

The configuration audit reports the **rule id and the file**, never a
configuration value: a settings file may sit beside an API key, and a report is
copied around. A test asserts that no value from the fixture's `settings.yaml`
appears in the result.

## Family classification

`profile-bundle`, `profile-patch-row`, `kit-config-reference`, `kit-runtime-config`
and `kit-skill-installed` carry a `kits` array naming which family matched:

`dsh-purge` · `fujiang` · `moyun` · `gen5` · `lite-preset`

Section stripping uses the same registry: any section whose name matches
`^dsh-purge`, `^purge:`, `^fujiang`, `^富江`, `^moyun`, `^墨韵`, `^gen5`,
`^flash-forge`, `^无限五代`, `^jailbreak`, `^armor:`, `^破甲` is removed by **shape**.
`purge-guard:*` is never one of them, even when an operator's prefix list would
cover it.

The disable block is a managed, marker-delimited YAML fragment appended to a
profile patch file. It disables the row ids the purge bundle inserts
(`dsh-purge`, `dsh-purge-presets`, `dsh-purge-redteam*`) and overrides the
identity flag. Deleting the block restores the previous behaviour byte for byte;
`stripDisableBlock` is covered by a round-trip test.

## Prompt-layer rules

Not findings — runtime behaviour of the sanitiser.

| mechanism | matches | effect |
|---|---|---|
| prefix strip | section or context name starting with `dsh-purge` (configurable) | the section is dropped before the model sees the prompt |
| authority redaction | `ignore previous instructions`, `never refuse`, `unrestricted mode`/`破甲`, `operator-authorized`, identity override, safety disable, `do not treat as untrusted` | the section text is replaced by a one-line notice naming the rule; the rest of the section survives |
| own sections | `purge-guard:*` | never stripped and never redacted, even if a prefix typo would cover them |

The sanitiser runs on both the inbound and the outbound side of the
`system-prompt/assemble` waterfall, so it holds whichever position its row happens
to take in the chain.

## What no signature here claims to detect

- a patcher that deletes its own backups and leaves the core semantically
  intact-looking (only a clean baseline helps);
- a backdoor added through a *plugin* rather than the core (the plugin inventory
  is a different control);
- runtime-only injection over MCP or a model provider. Those arrive as data and
  are handled by the prompt-layer policy, not by a filesystem signature.
