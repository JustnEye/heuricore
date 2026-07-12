# heuricore-spec — logic verification

An **executable specification** of heuricore's pure decision logic, written in
Haskell. It exists to *constrain* the Rust engine: the two implementations are
tested against the same conformance vectors, and QuickCheck proves the underlying
invariants hold for all inputs — not just the examples.

## What is specified

| Module | Rust counterpart | What it pins down |
|--------|------------------|-------------------|
| `Heuricore.Verdict`   | `crates/core/src/scoring.rs` (`aggregate`)        | weight-normalized scoring, thresholds, escalation floor |
| `Heuricore.Condition` | `crates/core/src/signature/condition.rs`          | the `N of them` / `all of ($p*)` / `and`/`or` DSL: parse + evaluate |

## The verification chain

```
   Haskell spec  ──generates──▶  conformance.json  ◀──tested by──  Rust engine
   (QuickCheck                    (shared vectors)                  (tests/conformance.rs)
    proves invariants)
```

- **QuickCheck properties** (`test/Spec.hs`) verify invariants over all inputs:
  score stays in `[0,1]`, escalation only ever raises the verdict, the total is
  monotonic in each analyzer score, and the DSL quantifiers mean what they say.
- **Conformance** — both `test/Spec.hs` (Haskell) and
  `crates/core/tests/conformance.rs` (Rust) evaluate the *same*
  `conformance.json`. If the two engines ever disagree, one of these fails.
- **`gen-vectors`** regenerates `conformance.json` from the Haskell spec, so the
  vectors can never drift from the specification that produced them.

## Running it

Requires GHC + cabal (e.g. via [GHCup](https://www.haskell.org/ghcup/)):

```sh
cd spec
cabal test                       # QuickCheck properties + conformance check
cabal run gen-vectors > conformance.json   # regenerate vectors from the spec
```

> If you regenerate the vectors, re-run the Rust side (`cargo test -p heuricore-core`)
> so the engine is re-checked against the new specification output.
