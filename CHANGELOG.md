# Changelog

All notable changes to this project. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning: [SemVer](https://semver.org/).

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
- **Tests** — 34 cases over a synthetic patched install: scanner coverage,
  baseline drift, repair/revert round-trip, prompt sanitiser, config validation
  and plugin wiring.

### Notes

- Scan of the reference install: 338 packages, 1 802 files, 61 MB in ~0.9 s
  (eight concurrent readers; the first sequential version took 25 s and timed
  out).
- `purge-bundle-cache` is medium rather than high: the directory is also the
  installed bundle source, and removing it while a profile still lists it in
  `dsh.profile.bundles` breaks boot. Repair leaves it in place and says so.