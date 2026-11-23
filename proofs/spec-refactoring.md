# Refactoring a Lean spec so a human can review it

Notes on how keyshare's reviewed specification (`proofs/aeneas/KeyshareSpec.lean` and
`proofs/aeneas/KeyshareSpec/Defs.lean`) was restructured. Use them as a recipe for
similar work.

## The goal

The person reviewing should only have to read theorem statements. The old statements
were correct, but each one repeated long nested formulas, for example
`∀ J, J.Nodup → (∀ j ∈ J, j < n) → t ≤ J.length → ∀ bytes lens, Encodes … → combine … ⦃ … ⦄`.
Readers do badly at spotting the small differences between near-copies. The aim was a
set of definitions where:

- each one can be held in mind and checked on its own;
- each uses only definitions above it;
- the theorems become short sentences built from those names.

## Principles, from Lamport's "How to Write a 21st Century Proof"

- **Structure and naming.** Every repeated idea gets a name. Every hypothesis gets a
  meaningful name (`hin`, `hfit`, `hJ`, `hvalid`).
- **Assume/prove.** A theorem is: the variables, then the named assumptions, then the
  conclusion. Nothing is assumed silently.
- **A module of small definitions.** Like his 19-line calculus module, each definition
  is built from earlier ones: `Joined` → `Encodes` → `CombinesTo` → `Recovers`.
- **Four to ten items per level.** The definitions sit in numbered groups of 2–8. A
  group that grew to 16 was split in two.
- **Prose is a sketch, not the statement.** A doc comment says what the definition
  means in a sentence or two. Long prose restatements of a formula (bullet lists of
  conditions) were replaced by named definitions.
- **Hypertext.** The rendered page links every use of a name to its definition, and
  lists under each definition what uses it.

## Technique

### 1. Find the repetition

Read all the theorem statements side by side and list the sub-formulas that appear
more than once, or that differ only slightly. In keyshare:

| Repeated pattern | Became |
| --- | --- |
| `1 ≤ t ∧ t ≤ n ∧ n ≤ 255 ∧ coeffs.length = …` | `ValidThreshold`, `ShamirInputs`, `XorInputs` |
| `match r with \| .Ok s => valid ∧ good s \| .Err _ => ¬ valid` | `SucceedsIff` |
| `(shareList s).length = n ∧ ∀ j < n, length … ∧ header …` | `Shaped shares n header bodyLen` |
| `∃ shares, r = .Ok shares ∧ P (shareList shares)` inside `⦃ ⦄` | `ReturnsShares m P` |
| `∀ J, J.Nodup → (∀ j ∈ J, j < n) → t ≤ J.length → P (pick shares J)` | `Distinct`, `ForEachChoice t n shares P` |
| `∀ bytes lens, Encodes … → combine … ⦃ res => ∃ c, res = .Ok c ∧ Q c ⦄` | `CombinesTo`, then `Recovers` and `NeverWrong` |
| length, header and count conditions on altered shares | `AlteredAtMost m recv sent` |
| `∀ s s' v, count view s v = count view s' v` | `PerfectlyHides view` |
| the `\|prob real − prob dummy\| ≤ adv + adv` bound | `HidesWithGenerator view` |
| three near-identical "filter the lines of block b" counts | one `countInBlock`, with `readIn`, `wrongLines` and `keptIn` as one-line uses of it |
| `∀ b < numBlocks, blockData b ≤ count b` (fec and text) | `EnoughInEachBlock`, then `EnoughRead` and `EnoughKept` |
| `payload.length k.val p.val` passed everywhere | `structure Layout`, plus `fecLayout` and `layoutOf`; theorems use `let L := …` |
| every `x ≤ Usize.max` | `Fits x`, explained once |

Two things to watch:

- **Differences matter more than likenesses.** If two theorems really differ (Shamir
  accepts threshold `some t` or `none`; XOR accepts `none` or any `some t` with
  `t ≤ n`), state the difference visibly. Don't hide it inside a shared definition.
- **Prefer a conjunction of two named facts to a quantified disjunction.**
  `Recovers chosen (some t) secret ∧ Recovers chosen none secret` reads better than
  `∀ thr, thr = some t ∨ thr = none → …`.

### 2. Don't touch the proofs: add an adapter file

The existing `*_proof` theorems in `CodeProofs/` stay as they are. A new file,
`CodeProofs/Readable.lean`, restates each theorem in the new vocabulary and proves it
from the old one. `KeyshareSpec.lean` then just says
`:= KeyshareCode.Readable.<name> …`, and Lean checks the statements are identical.

Most adapters are a few lines:

- `unfold` the new definitions;
- `apply WP.spec_mono (old_proof …)`;
- `rintro r ⟨shares, rfl, h⟩`;
- rebuild with anonymous constructors.

If a new definition unfolds to exactly the old expression, no adapter is needed at
all: `:= old_proof …` typechecks by definitional unfolding. That worked for
`fec_round_trip`, `fec_corrupted` and `container_round_trip`, including through a
`let L := fecLayout …` and the `Layout` structure projections.

Adapters that needed a real argument:

- **Re-associating conjunctions.** `ValidThreshold t n ∧ coeffs…` is not definitionally
  `a ∧ b ∧ c ∧ d`. A lemma `shamirInputs_iff` (`simp [ShamirInputs, ValidThreshold, and_assoc]`)
  converts between them.
- **`ForEachChoice n n` for XOR.** The old statement said "exactly n"; the new one says
  "at least n". Getting `J.length = n` from `Distinct J n` needs `J.length ≤ n`, via
  `List.Nodup.subperm` into `List.range n` and then `Subperm.length_le`.
- **Lengths of `pick`.** The old statements quantified over `J.length`; the new ones use
  `sent.length`. `pick_length` plus `rw` closes the gap.
- **`Shaped` with header length `[1, j+1].length + L` versus `L + 2`.**
  `simp only [List.length_cons, List.length_nil, a]; omega`.

### 3. Changing a definition the proofs already use

Redefining `readIn`, `wrongLines` and `keptIn` via `countInBlock` broke only the proof
steps that did `unfold readIn` or `simp [readIn]`. Each needed `countInBlock` added to
its unfold or simp list: four sites in `Fec.lean` and one in `TextDecode.lean`. Find
them with `grep -n "readIn\|keptIn\|wrongLines" CodeProofs/*.lean`.

`Encodes` was redefined as `Joined bytes.val lens.val shares` with no proof changes,
because the proofs only used projections (`he.1`), which see through definitions.

### 4. Lean pitfalls hit

- `have` and `given` are reserved words and can't be binder names. The renames were
  `avail` and `chosen`.
- Avoid naming a binder `ok` when `open … Result` is active, because it shadows
  `Result.ok`.
- Changing `Defs.lean` rebuilds everything downstream, which is the large Fec proofs.
  Batch your `Defs.lean` edits before building. Check a single file quickly with
  `lake env lean KeyshareSpec/Defs.lean`.
- Keep `#assert_trusted` at the end of the spec, so each restated theorem is re-checked
  for `sorry` and for any axiom beyond the standard three and the `native_decide`
  checks.

### 5. Ordering and grouping `Defs.lean`

Groups run from the bottom layer up, and nothing is used before it is defined:

1. Basics
2. Inputs to splitting
3. Shares
4. Combining shares
5. What a coalition sees
6. Secrecy
7. The line code
8. Counting the lines of a block
9. The encrypted container
10. The printed text format

Each group is a `/-! ## … -/` heading, which the renderer numbers D1 to D10. Each
definition gets a one- or two-sentence doc comment saying what it means, written so
the reader can check the Lean against the sentence.

The file header explains the Aeneas notation once: `⦃ ⦄`, `.val`, `Slice`, `Vec`,
`deref`. Hypotheses that only bound sizes are explained once (`Fits`), not in every
theorem.

### 6. The review page

`proofs/render-spec.py` (no arguments) regenerates `proofs/keyshare-spec.html`:

- doc comments become prose;
- theorems are laid out as *For any* / *Assume* / *Then*, decided by a heuristic:
  binders whose names start with `h` or are `H`, and whose type isn't `Type`, count as
  assumptions;
- definitions are numbered D*g*.*i* and theorems T*g*.*i*;
- every defined name links to its definition, and each definition has a "used by" list;
- proof references are greyed out.

To reuse it, change the default paths in `main()`, and add any reserved words to
`KEYWORDS` and any extra types to `TYPES`.

## Checklist

1. List the repeated sub-formulas across all statements.
2. Name each one as a small definition, bottom-up, with a one-sentence doc comment.
3. Group the definitions into 4–10 per heading; split bigger groups.
4. Rewrite the statements as variables, named assumptions, then a short conclusion.
5. Write the adapters in a separate, unreviewed file; leave the existing proofs alone.
6. Fix any `unfold` or `simp` sites broken by redefinitions.
7. Build everything, and confirm the axiom check still passes for every theorem.
8. Regenerate the page and read it top-down as a reviewer would.
9. Update any paper or README that quotes the statements.
