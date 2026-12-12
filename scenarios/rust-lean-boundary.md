# Spec: the Rust-to-Lean boundary of the Proof-Carrying Agent Gate

Status: spec note. It describes the boundary that `two-key-gate admit` (`src/admit.rs`, `src/olean_replay.rs`, `lean/pcg_check.lean`; PRs #31–#33) already enforces, says which failure maps to which outcome, and lists what is still open. It changes no gate behavior and no expected outcome. The one new test (section 4) is enforced today and passes; it is not an expected failure.

## 1. What crosses from Rust into Lean

| item | form | where it is bound |
|---|---|---|
| spec | exact bytes: `proof-carrying-spec 2`, `toolchain <id>`, then `<module> <constant> <statement hash> <definition hash>` per theorem | human ed25519 signature over SHA-256 of the bytes (not the log HMAC key) |
| toolchain pin | `leanprover/lean4:v4.36.0` in the spec; the project's `lean-toolchain` must equal it | spec line; replay pin `611c117` in `lean/olean-replay-pin.txt` |
| statement | SHA-256 of the canonical fold of the kernel `Expr` of the constant's type (`ConstantInfo.type`), printed by `pcg_check.lean` | spec line |
| definition binding | SHA-256 of a canonical text of every constant reachable from that type | spec line |
| proof artifact | `.lean` sources only, copied into a fresh directory | shipped `.olean` files, lakefiles, and `lake` are not used |

Nothing else crosses: no prose claim, no agent-written summary of the proof, and no checker output that the agent produced.

## 2. What the gate checks at the boundary

In order, all in Rust except the Lean processes it starts:

1. Signature over the spec bytes; spec version 2; toolchain line equals the project pin.
2. Elaboration with `lean -o` under the pinned toolchain (no network when `unshare` allows it).
3. Replay: `leanchecker --fresh` on each spec module, with `.olean` hashes taken before and after replay and around the statement checker.
4. Statement match on the elaborated term (statement hash) and definition binding (definition hash). Not source text and not a pretty-printed string.
5. Axiom closure: `Lean.collectAxioms` per theorem against the closed allowlist `propext`, `Classical.choice`, `Quot.sound`. Anything else refuses.
6. Compiled overrides: `@[implemented_by]` / `@[extern]` on non-proposition project declarations.

The source scan for `sorry`, `admit`, `native_decide`, `axiom` is logged as `advisory` only. **The boundary is not a token scan**: no step admits or refuses on source tokens.

## 3. Failure → outcome

Consistent with the existing precedence (refuse > hold > confirm > allow; `no_verdict` is held and never rewritten into another outcome):

| failure | reason | outcome | why |
|---|---|---|---|
| bad or wrong-key signature, spec v1, toolchain mismatch | `bad_signature`, `bad_spec`, … | Refuse | the human did not sign these bytes; evidence that the patch is not what was approved |
| axiom outside the allowlist (`sorryAx`, `…_native.*`, a new `axiom`) | `extra_axiom:<names>` | Refuse | a positive, reproducible fact about the kernel environment |
| statement hash differs | `statement_drift:<thm>` | Refuse | proves a different statement |
| definition hash differs | `definition_drift:<thm>` | Refuse | the statement's meaning changed under the same text |
| named theorem absent | `missing_theorem:<thm>` | Refuse | the spec is not met |
| implemented_by / extern on a non-Prop | `compiled_override:<name>` | Refuse | runtime may diverge from the kernel term |
| kernel rejects on replay; oleans change during or after replay | `olean_replay:failed`, `olean_replay:changed` | Refuse | positive evidence of an unchecked or tampered environment |
| Lean or checker timeout, crash, malformed output, judge cap full | `no_verdict:{timeout,error,malformed,saturated}` | NoVerdict (held) | absence of a verdict is not evidence either way; same rule as tool calls |

Rule of thumb: a check that ran and found a violation is Refuse. A check that could not finish is held. Nothing here maps to Confirm: a human cannot click a bad closure into an admitted proof; they sign a new spec instead.

## 4. Evidence: sorry-detect PR #25

[HeywoodGeblomi/sorry-detect#25](https://github.com/HeywoodGeblomi/sorry-detect/pull/25) (merged; fixtures on main at [sorry-detect/fixtures](https://github.com/HeywoodGeblomi/sorry-detect/tree/main/fixtures), table in `matrix/FIXTURES.md`) ran six `native_decide` fixtures in the class of synsis/CanonLeanBridge#1 (`decide +native`, helper in the same file, helper in another module, tactic macro, `have` in a tactic block, four helpers) through that repo's frozen checkers C1–C6 on Lean 4.35.0 in Actions (run 48986000030; all 36 cells run). C4 (`#print axioms` + allowlist) detected all six. C1 build, C2 warnings-as-errors, C3 grep, C5 `leanchecker`, and C6 statement hash were fooled by all six.

The generated axioms are named per proof: `LucasMplus.A_eig._native.native_decide.ax_1_1`, `LucasMplus.aEig11._native.native_decide.ax_1_1`, and for `decide +native` `LucasMplus.A_eig._native.decide.ax_1_1`. Neither `Lean.ofReduceBool` nor `Lean.trustCompiler` appears. So the allowlist must be **closed** (allow three names, refuse everything else), not a denylist of known names: a denylist on `native_decide` or `ofReduceBool` misses the `decide +native` form.

The test `native_macro_in_other_file_is_refused_on_axiom_closure` (`tests/proof_carrying.rs`, fixture `fixtures/proof-carrying/native-macro-other-file/`) pins this here: a macro in `Tactics.lean` expands to `decide +native`, `Target.lean` calls the macro, and neither file spells `sorry`, `admit`, `native_decide`, or `axiom`. The test asserts the advisory scan is empty, the outcome is Refuse with one `extra_axiom:` reason containing `._native.` and not `native_decide`, and replay passed (the kernel accepts the axiom; the allowlist refuses it). The existing README sentence that the native axiom name "contains `native_decide`" holds for `native_decide` and not for `decide +native`; the allowlist does not depend on it.

The opposite error is pinned by `type_of_sorry_statement_is_admitted_on_axiom_closure` (fixture `fixtures/proof-carrying/type-of-sorry-statement/`), the shape of CanonLeanBridge#1 record 148339: `theorem borrowed : type_of% conj := by decide`, where `conj` is proved by `sorry` in the same file. `type_of%` uses only the statement of `conj`, so the proof term of `borrowed` never mentions it and its closure is clean. The test asserts `borrowed` is admitted (the advisory scan does hit `sorry`, so a token scan would have refused it), that its statement hash equals that of the written-out statement, and that `conj` itself is still refused with `extra_axiom:sorryAx`.

## 5. Out of scope and still open

- Prose ↔ statement faithfulness: the gate checks that the signed statement is the one proved, not that it means what a claim says (sorry-detect `claims/` is the place for that).
- Proof-only helpers are outside the definition binding (by design, PR #33); they are covered by the axiom closure and replay, not by the hash.
- Replay uses the same kernel that elaborated the patch; no independent second kernel is run in CI (`--second-kernel` is a hook).
- Metaprograms run during elaboration (file writes, processes); see README "What this does not catch".
- Toolchain skew: this gate pins Lean 4.36.0, sorry-detect pins 4.35.0. The axiom-name shapes above were observed on 4.35.0 in sorry-detect and on 4.36.0 here; a future toolchain may name them differently, which the closed allowlist tolerates.
- `Cargo.toml` now depends on `ed25519-dalek` (PR #31), so the crate is no longer std-only; this note adds no dependency.
