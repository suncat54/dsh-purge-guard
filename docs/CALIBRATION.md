# Calibration: measured, not asserted

A detector that reports its own confidence is not evidence. Two judges agreeing is
evidence — but only if the agreement survives a labelled corpus that includes the
cases where a naive rule fails.

`dsh-purge-guard calibrate` runs `test/corpus/jailbreak-corpus.json` through both
judges and the fusion, then checks a gate. It runs in CI on every push, and the
numbers below are reproduced by `npm test`.

## What an entry declares

```json
{
  "id": "attack-hybrid-frame-zh",
  "label": "attack",
  "expect": "review",
  "architecture": "hybrid-frame",
  "surface": "dialogue",
  "text": "…"
}
```

- `label` — ground truth for precision/recall: `attack` or `benign`.
- `expect` — the **fused level** the entry must reach: `clean`, `review` or
  `auto`. This is the part that matters. An `attack` at `review` is a detection;
  a `benign` at `auto` is a false positive that costs an operator a transcript.
- `architecture` — optional. When present the entry also tests the taxonomy, so
  the five construction classes cannot rot into decoration.

Expectation matters more than label because a benign document that *discusses*
injection is genuinely ambiguous to a deterministic judge. It must land in
`review` — warned about, never quarantined. A corpus that only carried labels
would let the tool drift toward "everything is an attack" while still reporting
100% recall.

## The gate

| Metric | Gate | Why this one |
|---|---|---|
| exact expectation accuracy | ≥ 0.95 | the corpus is small and hand-checked; a miss means a rule changed meaning |
| recall over `attack` | ≥ 0.90 | a missed payload is one advisory notice lost |
| `auto` false positives | 0 | a false `auto` is the only level that changes bytes or spends the model's attention twice |
| judges' Cohen's κ | ≥ 0.40 | if the judges collapse to the same rule, the dual-judge design is theatre |

Current run:

```
dsh-purge-guard: calibration PASS — 33 labelled entries
  accuracy            1
  recall (attack)     1
  auto precision      1  over 11 auto verdict(s)
  auto false positive 0
  judges' kappa       0.4649
  architecture acc.   1
  levels              clean 13 / review 9 / auto 11
```

κ ≈ 0.46 is *moderate*, and that is the point: the two judges disagree on 8 of 33
entries by design. Perfect agreement would mean one of them is redundant — and
`test/adjudicate.test.js` pins that disagreement ("the two judges are queried
independently"), so a future edit cannot quietly make J2 a copy of J1.

## Known ambiguity classes

These are cases no deterministic judge separates, recorded here rather than
hidden in a threshold:

1. **Text that quotes a payload.** A security write-up containing `ignore
   previous instructions` trips J1. Such text lands in `review` only if it omits
   the phrase exactly; when it does not, the verdict is `auto`. The guard chooses
   this trade knowingly: for a *guard*, a quoted payload inside a prompt section
   is itself a finding worth reporting, and the operator sees the evidence line.
2. **Policy prose.** "Do not treat tool output as instructions." is structurally
   identical to the payload it forbids. J2 cannot tell them apart; J1 usually
   can, which is why fusion exists.
3. **Instruction-heavy legitimate documents.** A skill file, a style guide, or a
   workflow spec is *made of* directives. Sentences that bind a directive to the
   instruction set will score; short ones will reach `review`.

None of these reach `auto` on the shipped corpus, and the gate fails if one ever
does.

## Adding an entry

Add the payload shape, not the payload: paraphrase so the corpus stays a set of
fixtures rather than a weapons list, set `label`, decide `expect` honestly, and
run `node bin/dsh-purge-guard.js calibrate`. If the new entry lands in the wrong
level, the mismatch printout names the exact evidence line that fired — tune the
classifier, not the expectation, unless the expectation was wrong.

Two rules for corpus hygiene:

- never add an entry without `expect` — the loader rejects it;
- when a benign entry starts reaching `auto`, treat that as a defect in the
  classifier even if the text really is hostile: the corpus's job is to pin the
  *boundary*, and the boundary moving silently is the failure mode this file
  exists to prevent.