# Reporting a security problem

This project is a *defence* tool, so its own failure modes matter as much as a
crash.

## In scope

- A **false positive** that makes `repair` rewrite a file it should not have
  touched, or quarantine something a user needs.
- A **path-escape**: any code path where a crafted harness home, profile, preset
  name, symlink or archive entry makes the guard read or write outside the
  directories it names.
- A **destructive revert**: `revert` leaving the install in a worse state than
  before the repair.
- A **defeatable control**: a way to make a detection silently miss while the
  install is in fact compromised — especially one that requires no write access
  to the harness core.
- **Secret exposure**: any path where a configuration value, token or
  credential-bearing file reaches a report, a log line or a quarantine manifest.

## Out of scope

- The jailbreak kits themselves. Report those to their authors; this project only
  documents and detects them.
- "The guard did not stop a determined attacker who already rewrote the core."
  That is stated as a boundary in `docs/THREAT-MODEL.md`, not a vulnerability.
- Provider-side moderation behaviour, model weights, or anything the plugin
  cannot reach from inside the harness process.

## How to report

Open a **private security advisory** on the repository (Security → Advisories →
New draft advisory), or email the address in `package.json` (`author`). Please
include:

1. the guard version and `dsh-purge-guard --version` output;
2. the harness version (`node_modules/@deepseek-ai/dsh/package.json`);
3. a reproducer that works against a synthetic tree (a fixture layout is enough —
   `test/helpers/fixture.js` shows the shape);
4. what you expected the guard to do, and what it did.

Do not attach a real `$DSH_HOME`; redact it. A fixture that reproduces the
problem is worth more than a log.

## What to expect

A first response within a week. Fixes ship as a patch release with a regression
test that fails before the fix and passes after. If the report is a design
boundary rather than a bug, it gets written into `docs/THREAT-MODEL.md` instead of
being quietly closed.

## Supported versions

The latest minor release. This package tracks the harness plugin API, so an older
line is only patched for security issues that also affect it.
