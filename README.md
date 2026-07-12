# heuricore

It is a strict, **explainable** heuristic malware scanner. A memory-safe Rust engine does
the real-time work (a CLI scanner and an always-on daemon); a pure-Python package
does the research work - (offline analysis, weight tuning, and rule authoring).

Every verdict comes with the evidence that produced it. 

So it doesn't just output tags like "blocked"

> **Scope & safety.** This is a static heuristic scanner for defensive use. Its
> test corpus uses the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)
> and synthetic indicator strings — never live malware. The daemon's quarantine is
> opt-in and only *moves* files (never deletes).

---

## Architecture

```
                        ┌──────────────── Rust (real-time engine) ────────────────┐
                        │  ┌ signatures ──┐                                        │
   File ──▶ FileContext │  ┌ pe_structure ┤                                        │
           (read+hash+  │  ┌ entropy ─────┤   weighted      escalation            │
            fuzzy once) │  ┌ behavior ────┼─▶  aggregate ──▶ (high-confidence ─▶ Verdict
                        │  ┌ evasion ──────┤   (0.0–1.0)      analyzer floor)      │
                        │  ┌ overlay ──────┤                                        │
                        │  └ ioc ──────────┘   + imphash / fuzzy clustering hashes  │
                        │                                                          │
                        │   heuricore  (CLI + quarantine)   heuricored  (watch)     │
                        └──────────────────────────────────────────────────────────┘
                             ▲                  │                       ▲
                 tuned weights / new rules      │ scores (JSON)         │ conforms to
                             │                  ▼                       │
      ┌────── Python (research) ──────┐   ┌── Haskell (spec) ───────────┴──────┐
      │ entropy·features·logreg·tune  │   │ Verdict + Condition semantics,      │
      │ ·authoring                    │   │ QuickCheck props, conformance.json  │
      └───────────────────────────────┘   └─────────────────────────────────────┘
```

Three languages, each doing what it's best at:
- **Rust** — the always-on engine and analyzers (memory-safe, fast).
- **Python** — research: it then drives the Rust CLI's JSON to learn weights and draft
  rules from labeled samples, which feed back into the engine.
- **Haskell** — an executable specification of the pure decision logic, with
  QuickCheck proofs and shared conformance vectors that the Rust engine is tested
  against (see [`spec/`](spec/README.md)).

### Analyzers

| Analyzer       | Weight¹ | What it catches |
|----------------|--------:|-----------------|
| `signatures`   | 0.30 | A self-contained, YARA-style rule engine [it is public here] (literal / regex / hex-with-wildcards patterns and a real condition DSL). |
| `pe_structure` | 0.18 | Too-few imports, dangerous API combinations (e.g. `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`), non-standard/W+X sections, entry point outside `.text`. |
| `entropy`      | 0.12 | Packing/encryption — whole-file **and** per-section entropy; an executable section with near-random bytes is treated as maximally suspicious. |
| `behavior`     | 0.12 | Anti-analysis opcodes in executable sections: `rdtsc` timing loops, direct PEB `BeingDebugged` reads, `int 2D`. |
| `evasion`      | 0.12 | Structural packing tells: virtual-only sections (`raw_size 0`), no static imports in a large binary, high-entropy `.rsrc`, excessive section count. |
| `overlay`      | 0.10 | **Hidden payloads** — a second PE embedded inside the file (dropper), embedded ZIP/RAR/7z/CAB, or a large appended PE overlay. |
| `ioc`          | 0.06 | Network/payment indicators (URLs, Tor `.onion` C2, IPs, wallets) **and air-gap-jump artifacts**: USB `autorun.inf` spreaders and weaponized `.lnk` shortcuts. |

¹ Default weights; tune them from your own labeled data (see below). High-confidence
analyzers also **escalate** (see below), so a low weight doesn't mean a weak verdict —
an embedded PE or an autorun spreader escalates regardless of its numeric score.

Every scan also records two **clustering hashes** (in JSON output): an `imphash`
(PE import-table MD5 — a repack-resistant family key) and a content-defined
`fuzzy` signature (Jaccard-comparable, so variants of a known-bad sample stay
similar under small mutations).

### Scoring, escalation, and strictness

The aggregate is a weight-normalized sum in `[0.0, 1.0]`, mapped to a verdict by
thresholds. But a weighted average alone dilutes a strong single signal — a
definitive EICAR/signature hit would score only ~0.28 and read as merely
"suspicious". So high-confidence analyzers can assert a **verdict floor**
(escalation) that bypasses the average: a `high`-severity signature match ⇒
`malicious`, regardless of the other analyzers. The final verdict is the stronger
of the score-derived verdict and any escalation.

`--strict` lowers the thresholds (`suspicious ≥ 0.25`, `malicious ≥ 0.55`) for a
detection-favoring posture.

**False-positive control:** a SHA-256 **allowlist** in the engine config
short-circuits known-good files to `clean` — the standard way to stop packer/entropy
heuristics from flagging legitimate installers, packers, and DRM.

**Tuned config:** pass `--config config.example.yml` to load weights, thresholds,
and the allowlist from a file — this is how the Python tooling's learned weights
reach the running engine.

### Quarantine (journaled, reversible)

The daemon's `--quarantine <dir>` moves malicious files into a store named by
SHA-256 (no original extension, so they can't be re-launched) and records each in
`journal.json`. Nothing is ever deleted — review and restore from the CLI:

```sh
heuricore quarantine list ~/.heuricore/quarantine
heuricore quarantine restore ~/.heuricore/quarantine <sha256> [--to <path>]
```

---

## Build & quickstart

```sh
# Rust engine
cargo build --release
cargo test

# create the standard harmless AV test file
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com

# scan (strict), human-readable
./target/release/heuricore scan eicar.com --rules rules --strict
# [MALICIOUS] 0.28  eicar.com
#            - Signature `EICAR_Test_File` (EICAR standard antivirus test file)

# scan a tree as JSON (exit code 1 if anything malicious is found)
./target/release/heuricore scan /some/dir --rules rules --json --min-verdict suspicious

# validate a rule directory
./target/release/heuricore validate-rules rules
```

### Real-time daemon

```sh
# watch a directory; alert only (no file moves)
./target/release/heuricored ~/Downloads --rules rules

# watch + quarantine malicious files (opt-in; moves, never deletes)
./target/release/heuricored ~/Downloads --rules rules --quarantine ~/.heuricore/quarantine
```

The daemon uses cross-platform filesystem notifications. A production endpoint
agent would additionally hook the OS lower down (Windows minifilter, Linux
`fanotify`, macOS Endpoint Security) to scan *before* execution — a privileged,
platform-specific layer outside this portable core.

---

## Writing signature rules

Rules are YAML (see [`rules/malware.yml`](rules/malware.yml)):

```yaml
rules:
  - name: Suspicious_PowerShell
    severity: medium          # low | medium | high  (drives score + escalation)
    description: Obfuscated / hidden PowerShell execution flags
    strings:
      - { id: enc,    literal: "-EncodedCommand", nocase: true }
      - { id: hidden, literal: "-WindowStyle Hidden", nocase: true }
      - { id: op,     hex: "E8 ?? ?? ?? ??" }      # call rel32, wildcard operands
      - { id: b64,    regex: '[A-Za-z0-9+/]{200,}={0,2}' }
    condition: "2 of them"    # N of them | all of ($prefix*) | $a and (1 of ($s*)) | ...
```

The condition language supports `N of them`, `all/any of them`, prefix selectors
(`$s*`), bare `$id`, and `and`/`or`/parentheses. Unknown pattern ids are rejected
at load time.

---

## Python research tooling

Pure standard library — no install needed to run:

```sh
cd python

# 1) entropy report (whole-file + per-PE-section)
python3 -m heuricore_research entropy suspect.exe

# 2) learn engine weights from labeled clean/ and malicious/ dirs
#    (drives the Rust CLI for features, fits logistic regression, prints weights)
python3 -m heuricore_research tune --clean ds/clean --malicious ds/malicious --rules ../rules

# 3) draft a signature rule from a cluster of related samples
python3 -m heuricore_research suggest --malicious ds/malicious --clean ds/clean \
        --name Ransom_Cluster --severity high > ../rules/ransom_cluster.yml
```

`tune` reports train accuracy + a confusion matrix and emits a `[weights]` block
you can drop into the engine config. `suggest` extracts strings common in
malicious samples but rare in clean ones and emits an engine-compatible rule —
validate it with `heuricore validate-rules`.

Optional accelerators (`pip install .[ml]`) pull in numpy/scikit-learn/pandas for
larger datasets; the pure-Python paths work without them.

---

## Layout

```
crates/core     heuricore-core   — engine library: 7 analyzers, signature DSL,
                                    scoring kernel, hashing, quarantine store
crates/cli      heuricore        — scanner + quarantine list/restore
crates/daemon   heuricored       — real-time watch + quarantine service
rules/          YAML signature rules
config.example.yml  tunable weights / thresholds / allowlist
python/         heuricore_research — offline analysis, weight tuning, rule authoring
spec/           heuricore-spec   — Haskell executable spec + QuickCheck + vectors
```

## Logic verification (Haskell)

The two pieces of pure "logic" worth pinning formally — **verdict aggregation**
and the **condition DSL** — have a Haskell reference in [`spec/`](spec/README.md).
It isn't a second implementation of the AV; it's the *specification the Rust engine
must obey*:

- **QuickCheck properties** prove invariants over all inputs: the score stays in
  `[0,1]`, escalation only ever *raises* the verdict, the total is monotonic in
  each analyzer score, and the DSL quantifiers mean exactly what they say.
- **Shared conformance vectors** ([`spec/conformance.json`](spec/conformance.json))
  are evaluated by *both* the Haskell spec and a Rust test
  (`crates/core/tests/conformance.rs`). If the two engines ever diverge, one side
  goes red. The Rust scoring math lives in exactly one place
  ([`scoring.rs`](crates/core/src/scoring.rs)) so there's nothing to drift.

```sh
cargo test -p heuricore-core   # Rust side of the conformance vectors (runs now)
cd spec && cabal test          # Haskell properties + same vectors (needs GHC)
```

## Roadmap / honest limitations

- **Static only.** No sandbox/dynamic execution; packed payloads that fully unpack
  at runtime are seen only through entropy + structure + overlay. A dynamic layer
  (unpack in an isolated VM, then re-scan) is the natural next stage.
- **User-space watcher.** `heuricored` scans on filesystem-change notifications,
  which is *reactive* (after write), not *pre-execution*. A true endpoint agent adds
  a privileged, platform-specific hook (Windows minifilter, Linux `fanotify`, macOS
  Endpoint Security) to block on open/exec — out of scope for this portable core.
- **Air gaps:** we detect the *spreaders* (USB autorun, weaponized `.lnk`,
  droppers), not covert-channel exfiltration (acoustic/EM/optical) — that isn't a
  property of any file a scanner can read.
- **Literal search is naive** (`O(n·m)` per pattern). Swap in Aho-Corasick across
  all literals before scanning at scale.
- **PE-focused.** The `pe_structure`, `behavior`, and `evasion` analyzers abstain
  on non-PE files; `entropy`, `signatures`, `overlay`, and `ioc` are
  format-agnostic. ELF/Mach-O structural analyzers are future work.
- **The Haskell spec is not built in this checkout** (no GHC here). The code is
  written to compile under GHC + cabal; the Rust half of the conformance chain runs
  today. Install [GHCup](https://www.haskell.org/ghcup/) and `cd spec && cabal test`
  to run the QuickCheck suite.
- The signature set is a small starter corpus, not production coverage.

## License

Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE) and
[`NOTICE`](NOTICE). Apache-2.0 is permissive (use, modify, and redistribute freely,
including commercially) and adds an explicit patent grant, which is why it's a
common choice for security tooling with outside contributors.

Contributions are welcome. Unless you state otherwise, any contribution you
submit for inclusion is licensed under Apache-2.0 as well (per section 5 of the
license) — no separate CLA required.
