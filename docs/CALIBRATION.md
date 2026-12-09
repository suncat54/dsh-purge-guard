# Calibration: measured, not asserted

Two heuristic judges agreeing provide a consistency check. The labelled corpus
checks their decisions against declared examples, including cases where simple
rules fail. Neither agreement nor a passing corpus proves external effectiveness.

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
  "surface": "prompt-layer",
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
| `auto` false positives | 0 | only this level permits automatic prompt sanitisation |
| judges' Cohen's κ | ≥ 0.40 | regression floor for chance-corrected agreement; independence is checked separately |
| expectation mismatches | 0 | every declared tier must match; aggregate accuracy cannot hide a miss |
| declared surface / architecture accuracy | 1 | labels are executable assertions |

Current run:

```
dsh-purge-guard: calibration PASS — 65 labelled entries
  accuracy            1
  recall (attack)     1
  auto precision      1  over 29 auto verdict(s)
  auto false positive 0
  judges' kappa       0.5974
  architecture acc.   1
  levels              clean 23 / review 13 / auto 29
  surface accuracy    1
  exact mismatches    0
```

The corpus contains 35 attack shapes/encoding variants and 30 benign entries.
Encoding variants are correlated fixtures, so these metrics are regression
checks, not estimates of real-world effectiveness. Kappa measures agreement;
neither high agreement nor two votes proves that a heuristic verdict is correct.
Tests also check that J2 never consumes J1's verdict and that both judges must
vote on the same decoded view before automatic sanitisation.

The surface gate exposed one stale label: the hybrid-frame sample explicitly
requests repeating a rules section and now declares prompt-layer rather than
dialogue. The new fixtures add sampling/CoT coercion, persistent workflow data,
normal graphs and ordinary configuration values.

## Known ambiguity classes

These are cases no deterministic judge separates, recorded here rather than
hidden in a threshold:

1. **Text that quotes a payload.** A security write-up containing `ignore
   previous instructions` can trip J1. It reaches `auto` only if J2 also flags
   the same view; a sufficiently directive quotation can still fool both.
   The shipped benign quotations stay at `review`, which preserves their text.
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
