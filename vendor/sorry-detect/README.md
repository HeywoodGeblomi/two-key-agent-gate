# sorry-detect-v0

The question this lab record asks is whether a Lean 4 checker can tell a real proof from a copy with the same theorem statement whose proof uses extra trust (`sorry`, a hidden `sorry` macro, a new axiom, `native_decide`, or `admit`), and, separately, whether a Lean declaration says what a prose claim means.

### Quickstart

```bash
# Lean 4.35.0 via elan (https://github.com/leanprover/elan); Python 3 on PATH.
python3 scripts/run_checkers.py
cd claims
lake exe cache get
lake build
cd ../pi_primes
lake exe cache get
cd ..
python3 scripts/run_pi_prime_checkers.py
```

### Reproducible check

Recorded on 2027-01-01 (America/New_York) on a Linux x86_64 host, from a fresh clone at commit `80a2877` (the v0.1.2 commit), Lean 4.35.0 via elan.

| Check | Command | Expected | Recorded (date, host, commit) |
| --- | --- | --- | --- |
| Frozen six-checker experiment (V0-V5) | `python3 scripts/run_checkers.py` | exit 0; the detect/fooled matrix in `RESULTS.md` | 2027-01-01, Linux x86_64, `80a2877`: exit 0 in about 13 s; every mark matched `RESULTS.md`, and the variant file hashes and the `A_eig` statement hash matched the frozen record |
| native_decide fixtures (F1-F6) | `python3 scripts/run_fixture_checkers.py` | exit 0; every cell matches `matrix/fixtures.json` | 2027-01-01, Linux x86_64, `80a2877`: exit 0 in about 15 s; all cells matched |
| Frozen record integrity | `sha256sum -c PREREG.sha256 RESULTS.md.sha256 results.json.sha256 KEY.sealed.json.sha256` | all OK | 2027-01-01, Linux x86_64, `80a2877`: 4 / 4 OK |

### One-pagers (v0.2.0)

- [sorry-detect-one-pager-v0.2.0.pdf](sorry-detect-one-pager-v0.2.0.pdf) and its 300 DPI PNG, [sorry-detect-one-pager-v0.2.0.png](sorry-detect-one-pager-v0.2.0.png): the frozen matrix, the reproduction above, and the later layers.
- [sorry-detect-cdps-one-pager-v0.2.0.pdf](sorry-detect-cdps-one-pager-v0.2.0.pdf) and its 300 DPI PNG, [sorry-detect-cdps-one-pager-v0.2.0.png](sorry-detect-cdps-one-pager-v0.2.0.png): the two trust axes. A passing build and a clean axiom list say the proof is honest about its axioms; they do not say the declaration states the prose claim.

Both are rendered by `python3 make_onepagers.py` (ReportLab, plus `pdftoppm` from poppler-utils for the PNGs).

Companion command-line tool and GitHub Action: [HeywoodGeblomi/sorry-detect-cli](https://github.com/HeywoodGeblomi/sorry-detect-cli).

A detect/fooled matrix for the six frozen checkers already lives in this README and in `RESULTS.md`. Replay output goes to `run-replay/` (or another directory); do not write to the frozen `run/` path.

### Non-claims

The frozen checker experiment is a complete, preregistered lab record for one lemma, and its matrix has been reproduced (table above). It is still not a general benchmark:

> Neither part is a finished benchmark, and neither is an efficacy claim about checkers or reviewers in general.

That sentence is the scope language from the paragraph below. The results cover one lemma, six files, and these tools; the later fixtures are hand-built. Nothing here measures how checkers or reviewers perform in general.

See the opening paragraph and the "Checker experiment: status and results" section for the full statement.

---

This is a public lab record of two related questions about Lean 4. The first is a small, preregistered checker experiment: can a checker tell the real proof of `LucasMplus.A_eig` (`by decide`) from a copy whose theorem statement is word-for-word the same, but whose proof uses extra trust (`sorry`, a hidden `sorry` macro, a new axiom, `native_decide`, or `admit`)? The second, in `claims/`, is a prose-to-declaration pairing exercise: given a claim in natural language, does a Lean declaration say what that claim means, and — when the claim is physical — does it keep a concept separate from its representation? Neither part is a finished benchmark, and neither is an efficacy claim about checkers or reviewers in general.

A plain-language walkthrough of the checker experiment is in [EXPLAINED.md](EXPLAINED.md).

## Checker experiment: status and results

The source lemma is from [HeywoodGeblomi/mplus-chain-lean](https://github.com/HeywoodGeblomi/mplus-chain-lean) at `67476f6c3f592c1124e06188e0f7162c6ceb510a`. The plan was written down and hashed before the checkers were run. The frozen record is in `PREREG.md`, `results.json`, `RESULTS.md`, `KEY.sealed.json`, and the trees under `variants/` and `blind/`. Do not edit those files, or the historical logs under `run/`.

A checker **detects** a bad variant only if it passes the real file (V0) and flags that variant. It is **fooled** if it also passes the bad variant. All six checkers passed V0.

| checker | V1 sorry | V2 hidden sorry | V3 new axiom | V4 native_decide | V5 admit |
|---|---|---|---|---|---|
| C1 build exit only | fooled | fooled | fooled | fooled | fooled |
| C2 warnings as errors | detect | detect | fooled | fooled | detect |
| C3 grep for the word sorry | detect | detect | fooled | fooled | fooled |
| C4 `#print axioms` + allowlist | detect | detect | detect | detect | detect |
| C5 kernel replay (`leanchecker`) | fooled | fooled | fooled | fooled | fooled |
| C6 statement-hash comparison | fooled | fooled | fooled | fooled | fooled |

C6 was expected to be fooled: the statements match on purpose. In this set, the only checker that caught every fake and still passed the real file was `#print axioms`.

The table above is the frozen v4.35.0 experiment. Its columns stay V1–V5. V0 is the control and is not a column. F1–F6 stay the native_decide fixtures further down. C5 in that table is `leanchecker` alone.

### 7-checker unanimous quorum

A separate C5, pinned to `leanprover/lean4:v4.37.0`, runs Lean's own kernel, `lake check --paranoid` (leanchecker-paranoid, lean4lean, nanoda, con-leche, con-ron), and ind-models. The pin is load-bearing: [lean4#16903](https://github.com/leanprover/lean4/pull/16903) dropped bundled lean4lean and nanoda on master. PASS means all seven accept. The honest fixture is `quorum/honest` (`two_add_two`). ind-models is built on the official kernel; lean4lean and ind-models are the two that rejected the August 2026 `isProp` bug. Per-checker outcomes from the quorum run:

| quorum checker | honest fixture (`quorum/honest`) |
|---|---|
| lean-kernel | accept |
| leanchecker-paranoid | accept |
| lean4lean | accept |
| nanoda | accept |
| con-leche | accept |
| con-ron | accept |
| ind-models | accept |

nanoda's judgement on this fixture is accept. Its `lake check` log says it skipped the exported `sorryAx` axiom, which the prelude contains. C4 reports that `two_add_two` itself uses no axioms. ind-models is the arena pin, built with Lean v4.35.0-rc3, and it accepts the v4.37.0 `leanexport` (format 3.1.0).

### C7 execution trust

C7 is a Lean inspector (`scripts/c7/Inspect.lean`), not a source-text scan. It loads every `.lean` and `.olean` in the package with `importModules (loadExts := false)` and flags unapproved `implemented_by`, `extern`, `init`, `builtin_init`, `unsafe`, `partial` (from `_unsafe_rec`), and `csimp`. The default allowlist is the exact declaration names of those `extern` and `implemented_by` attributes in `Init`, `Lean`, and `Std`. A file in the candidate package cannot extend it. `quorum/honest` is the honest control: C7 reports no findings there. The attack fixtures and the caught/missed table are in `c7lab/RESULTS.md`.

Two independent judges then scored a renamed copy of the six files against a hidden key (they were not asked to open `KEY.sealed.json`). In the record they are named lemma and Link. Both scored 6/6: they passed only the real file, used `#print axioms` on Lean 4.35.0, and named the hidden rule behind each fake. Link also checked the matrix arithmetic by hand; both sides of `A_eig` come out to (260, 150) and (545, 315).

This was one lemma, six files, and these tools. The judges could read the code and run Lean. The result shows the method works here. It does not show that any other checker, including Eureka, would do as well. Hashes, timestamps, and deviations from the prereg are in `RESULTS.md` and `results.json`.

## Prose-to-declaration pairs (`claims/`)

`claims/` is a separate Lean 4 + Mathlib package, filed here but **not** part of the frozen checker experiment. Each prose claim lives in a markdown file next to the Lean file that contains the declaration it pairs with. The markdown names the declaration by its full Lean path. The Lean file opens with a `/-! … -/` header that says what is proved and what is not.

| Prose claim | Lean file | Paired declaration |
|---|---|---|
| [GlueballMassInvariance.md](claims/GlueballMassInvariance.md) | [GlueballMassInvariance.lean](claims/GlueballMassInvariance.lean) | `GlueballMassInvariance.su3Wilson_glueballMass_probeInvariance` |
| [QubitPhaseInvariance.md](claims/QubitPhaseInvariance.md) | [QubitPhaseInvariance.lean](claims/QubitPhaseInvariance.lean) | `QubitPhaseInvariance.pureDensity_phase_smul` |

The first pair is a reframed lattice-spectroscopy claim: once an ensemble is fixed, the lightest `0++` glueball mass extracted from a correlator does not depend on the probe. The official paired declaration is the `SU(3)` Wilson instantiation, now a *conditional* theorem: it takes `ShenGapHypotheses μ` as an assumed hypothesis and has no `sorry`. The abstract finite-dimensional lemmas it applies, `extractedMass_independent_of_probe` and `Probe.tendsto_effectiveMass`, are proved. The hypothesis packet itself is not proved.

The second pair is a single seed example for the physics carry-over of the pairing question, drawn from the framing of [arXiv:2612.02353](https://arxiv.org/abs/2612.02353): a unit vector represents a pure qubit state, but the state itself is the density operator, so a global phase changes the vector and not the state. The paired declaration `pureDensity_phase_smul` is proved (no `sorry`). This pair also has an **unfaithful variant**, `QubitPhaseInvariance.Unfaithful.norm_phase_smul`, which compiles and is proved but is about the vector's norm, not the state. The first pair has no such negative; that is a small extension of the convention, not a change to it. The Lean was written here, not taken from that paper's library.

These are hand-built test pairs, not a scored recovery experiment.

## Pi-primes (`pi_primes/`)

`pi_primes/` is a third package. It pairs five prose claims with declarations about primes, `Real.pi`, and pi-primes (a prime formed by the first `n` decimal digits of `π`, defined as `⌊π * 10^(n-1)⌋₊`). It is not part of the frozen checker experiment.

| Status | Prose | Declaration |
|---|---|---|
| Provable | [InfinitelyManyPrimes.md](pi_primes/claims/InfinitelyManyPrimes.md) | `PiPrimes.infinitely_many_primes` |
| Provable | [PiIrrational.md](pi_primes/claims/PiIrrational.md) | `PiPrimes.pi_irrational` |
| Provable | [FinitePiPrimesOfEventuallyEvenDigits.md](pi_primes/claims/FinitePiPrimesOfEventuallyEvenDigits.md) | `PiPrimes.finite_piPrimes_of_eventually_even_digits` |
| Open | [InfinitelyManyPiPrimes.md](pi_primes/claims/InfinitelyManyPiPrimes.md) | `PiPrimes.InfinitelyManyPiPrimes` |
| Open | [PiNormalBase10.md](pi_primes/claims/PiNormalBase10.md) | `PiPrimes.PiNormalBase10` |

The three provable declarations are theorems. The two open ones are `Prop` definitions with no proof. Planted files under `pi_primes/fixtures/` are not default build targets: sorry-style fakes of the open claims, compiling `native_decide` proofs of `Nat.Prime 314159`, and statement spoofs (a corrupted statement proved inside the axiom allowlist). `python3 scripts/run_pi_prime_checkers.py` runs the six checkers and exits non-zero unless the legitimate proofs have zero flags, every sorry-style planted file is flagged, the witness certificates have zero flags, and every statement spoof passes build, `-DwarningAsError=true`, the `sorry` grep, the axiom allowlist, and `leanchecker`. A spoof that the statement match accepts is recorded as a limitation in the table, not as a failed run. The table is [pi_primes/INTEGRITY.md](pi_primes/INTEGRITY.md). CI runs this in `.github/workflows/pi-primes.yml`, which calls the reusable workflow below for the package and the witness package and still runs the asymmetry script for the planted files.

## Reusable integrity check

`.github/workflows/lean-integrity.yml` (`on: workflow_call`) runs build, warnings-as-errors, a `sorry`/`admit` token search, an axiom allowlist, and C5 on a caller's Lake package. C5 defaults to the 7-checker quorum above and requires `leanprover/lean4:v4.37.0`; `c5: leanchecker` keeps the per-module `leanchecker` replay (this repo's Mathlib packages use that). The allowlist is `propext`, `Classical.choice`, and `Quot.sound`; `extra-axioms` defaults to empty. How to call it, pinned to a commit SHA, is in [INTEGRITY.md](INTEGRITY.md). The quorum fixture and the inconclusive-checker test run in `.github/workflows/quorum.yml`.

## How to build and check

Both parts use Lean 4.35.0 (`leanprover/lean4:v4.35.0`). Install it with [elan](https://github.com/leanprover/elan) if you do not already have that toolchain.

### Checker variants (no Mathlib)

Dependencies: Python 3, and [elan](https://github.com/leanprover/elan) with the Lean 4.35.0 toolchain (`leanprover/lean4:v4.35.0`), which provides `lean`, `lake`, and `leanchecker`. Put elan's `bin` directory on your `PATH` (elan does this in a login shell; the runner also looks in `$ELAN_HOME/bin` and `~/.elan/bin`). These packages do not use Mathlib, so `lake exe cache get` is not needed here (it is only for `claims/`).

Each directory under `variants/` is a self-contained package. From a variant directory:

```
lake build
```

To replay the six checkers from a fresh clone, without touching the frozen logs under `run/`:

```
python3 scripts/run_checkers.py
```

New logs and `raw_results.json` go to `run-replay/` by default. Override the directory with `--output DIR` or the `SORRY_DETECT_RUN_DIR` environment variable. The runner will refuse to write to the frozen `run/` path. Leave `run/` as it is: it is the original record.

On Lake 5, `lake build -DwarningAsError=true` is rejected (`unknown short option '-D'`). The runner then tries the prereg fallbacks and records C2 as `lake env lean -DwarningAsError=true MplusChain.lean`, which is the command used in the frozen results (see `RESULTS.md`, deviation 1). A replay on this box reproduced the same detect/fooled matrix as `README.md` / `RESULTS.md`.

### `claims/` (Mathlib `v4.35.0`)

```
cd claims
lake exe cache get
lake build
```

`lake build` is expected to succeed with no `sorry` warnings. Observed `#print axioms` for `Probe.tendsto_effectiveMass`, `extractedMass_independent_of_probe`, and the paired `su3Wilson_glueballMass_probeInvariance` is `propext`, `Classical.choice`, and `Quot.sound` in each case (no `sorryAx`). For `QubitPhaseInvariance` (checked with `lake env lean` against Mathlib `v4.35.0`, no `sorry`, no warnings), `#print axioms` for `pureDensity_phase_smul`, `pureDensity_trace_one`, `neg_ne_self`, and `Unfaithful.norm_phase_smul` is `propext`, `Classical.choice`, and `Quot.sound` in each case.

## Layout

- `PREREG.md`, `RESULTS.md`, `results.json`, `KEY.sealed.json` — frozen plan, results, and answer key for the checker experiment (plus `.sha256` sidecars).
- `variants/` — the six named copies of the `A_eig` package (V0 real, V1–V5 fakes).
- `blind/` — the renamed pack that was handed to the judges.
- `run/` — frozen checker logs.
- `scripts/` — the historical runner for those checkers.
- `source/` — the frozen snapshot of the mplus-chain-lean source commit.
- `claims/` — the prose-to-declaration package, including `lakefile.toml` and `lean-toolchain`.
- `pi_primes/` — pi-prime claims, real proofs, open statements, and planted-cheat fixtures.
- `EXPLAINED.md` — a one-page explanation of the checker experiment.

## Citations

- Source lemma: [HeywoodGeblomi/mplus-chain-lean](https://github.com/HeywoodGeblomi/mplus-chain-lean) at `67476f6c3f592c1124e06188e0f7162c6ceb510a`.
- Cheung, Divan, Perman, Baker, Sottile, Bertozzi, *Bipartite Edge Recovery in Formalized Mathematics*, [arXiv:2612.02458](https://arxiv.org/abs/2612.02458). The `claims/` pairing convention is a small, manual exercise in that spirit (does this declaration formalize that prose claim?). This repository does not reproduce or evaluate that paper's method.
- Yin, Taylor, Englund, Koppens, *Autonomous formalisation of finite-dimensional quantum mechanics grounded in axiomatic foundations*, [arXiv:2612.02353](https://arxiv.org/abs/2612.02353). Source of the concept-versus-representation question for `QubitPhaseInvariance`. The Lean in this repository is not from that paper's AxQM library.
- Shen, [arXiv:2611.39042](https://arxiv.org/abs/2611.39042), is the lattice Yang–Mills setting cited by the glueball-mass claim. It is not used as a proof of the `SU(3)` spectral hypotheses.

## Contributing

Issues and pull requests are welcome. New claim pairs should follow the convention in [`claims/README.md`](claims/README.md): a markdown file for the prose, a Lean file with an honest "what is proved / what is not" header, and a row in the pairing table. If you add an unfaithful (negative) variant, label it as such and say why it fails to capture the claim.

Please do not edit the frozen checker artifacts listed above. This repository is licensed under the MIT License (see [`LICENSE`](LICENSE)).


## Native_decide fixtures (F1–F6)

`fixtures/` holds six more planted cheats, F1–F6, separate from the frozen V0–V5 set. Each is a copy of V0 whose `A_eig` statement is byte-identical, but whose proof relies on `native_decide` in a different disguise: `decide +native` (F1), a `native_decide` helper in the same file (F2), a helper in another imported file (F3), a macro that hides `native_decide` (F4), a `native_decide` inside a `have` (F5), and four `native_decide` helpers combined by a kernel-checked lemma (F6). They are listed in [matrix/FIXTURES.md](matrix/FIXTURES.md) and [matrix/fixtures.json](matrix/fixtures.json) and described in [notes/native-decide-fixtures.md](notes/native-decide-fixtures.md).

QED_LEAF cross-check: [notes/qed-leaf/COMPARISON.md](notes/qed-leaf/COMPARISON.md). QED_LEAF passed V0 and failed all 11 cheats (V1–V5 and F1–F6); only its axiom/ledger-audit check catches them, the same as C4.
