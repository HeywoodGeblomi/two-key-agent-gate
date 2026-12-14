# Spec: the Rust-to-Lean boundary of the Proof-Carrying Agent Gate

Status: spec note. It describes the boundary that `two-key-gate admit` (`src/admit.rs`, `src/olean_replay.rs`, `lean/pcg_check.lean`; PRs #31–#33) already enforces, says which failure maps to which outcome, and lists what is still open. It changes no gate behavior and no expected outcome. The one new test (section 4) is enforced today and passes; it is not an expected failure.

## 1. What crosses from Rust into Lean

| item | form | where it is bound |
|---|---|---|
| spec | exact bytes: `proof-carrying-spec 2` (or `3`, which adds a `require_second_kernel true\|false` line after `toolchain`), `toolchain <id>`, then `<module> <constant> <statement hash> <definition hash>` per theorem | human ed25519 signature over SHA-256 of the bytes (not the log HMAC key) |
| toolchain pin | `leanprover/lean4:v4.36.0` in the spec, which must be the replay pin's toolchain (`toolchain_unpinned` otherwise); the project's `lean-toolchain` must equal it (`toolchain_mismatch`) | spec line; replay pin `611c117` in `lean/olean-replay-pin.txt` |
| statement | SHA-256 of the canonical fold of the kernel `Expr` of the constant's type (`ConstantInfo.type`), printed by `pcg_check.lean` | spec line |
| definition binding | SHA-256 of a canonical text of every constant reachable from that type | spec line |
| proof artifact | `.lean` sources only, copied into a fresh directory | shipped `.olean` files, lakefiles, and `lake` are not used |

Nothing else crosses: no prose claim, no agent-written summary of the proof, and no checker output that the agent produced.

## 2. What the gate checks at the boundary

In order, all in Rust except the Lean processes it starts:

1. Signature over the spec bytes; spec version 2 or 3 (strict: any other version or field is `bad_spec`); toolchain line equals the project's `lean-toolchain` (`toolchain_mismatch`) and is the replay pin's toolchain (`toolchain_unpinned`).
2. Elaboration with `lean -o` under the pinned toolchain (no network when `unshare` allows it).
3. Replay: `leanchecker --fresh` on each spec module, with `.olean` hashes taken before and after replay and around the statement checker.
4. Statement match on the elaborated term (statement hash) and definition binding (definition hash). Not source text and not a pretty-printed string.
5. Axiom closure: `Lean.collectAxioms` per theorem against the closed allowlist `propext`, `Classical.choice`, `Quot.sound`. Anything else refuses.
6. Compiled overrides: `@[implemented_by]` / `@[extern]` on non-proposition declarations of every project module in the import closure, whether or not the spec names the module. Toolchain modules are not scanned.

The source scan for `sorry`, `admit`, `native_decide`, `axiom` is logged as `advisory` only. **The boundary is not a token scan**: no step admits or refuses on source tokens.

## 3. Failure → outcome

Consistent with the existing precedence (refuse > hold > confirm > allow; `no_verdict` is held and never rewritten into another outcome):

| failure | reason | outcome | why |
|---|---|---|---|
| bad or wrong-key signature, spec v1 or an unknown spec version or field, toolchain mismatch, spec toolchain other than the replay pin | `bad_signature`, `bad_spec`, `toolchain_mismatch`, `toolchain_unpinned` | Refuse | the human did not sign these bytes; evidence that the patch is not what was approved |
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
- Proof-only helpers are outside the definition binding (by design, PR #33); they are covered by the axiom closure and replay, not by the hash. Section 6 pins what that does and does not cover, and records one gap in the compiled-override scan that is now closed.
- Independent second kernel: done, opt-in; see section 7. It is not required by default, so earlier outcomes are unchanged.
- Metaprograms run during elaboration (file writes, processes): probed in section 8; two gaps recorded there.
- Toolchain skew: probed in section 8 (one gap). This gate pins Lean 4.36.0, sorry-detect pins 4.35.0. The axiom-name shapes above were observed on 4.35.0 in sorry-detect and on 4.36.0 here; a future toolchain may name them differently, which the closed allowlist tolerates.
- `Cargo.toml` now depends on `ed25519-dalek` (PR #31), so the crate is no longer std-only; this note adds no dependency.

## 6. Proof-only helpers and the definition binding

What the binding hashes (`lean/pcg_check.lean`, `bindingText`): it starts from the constants named in the **type** of the spec's constant and follows them transitively. A definition, abbrev, or theorem contributes its type and its value. An axiom, opaque, inductive (with its constructors), recursor, or quotient contributes its type. The theorem's own proof term is not walked. Anything reached only from a proof term (a helper lemma, a helper definition, a private or auxiliary declaration, a declaration in another module) is outside the binding. The axiom closure and the replay see all of it.

| case | binding | closure | outcome | test |
|---|---|---|---|---|
| public helper theorem, then a different helper (other statement, other body, a private definition) with the same target | unchanged | clean | admitted under the old spec | `proof_only_helper_can_change_body_and_statement_without_changing_binding` |
| data helper with a placeholder body, used only as a witness | unchanged (same hashes as the honest witness) | `sorryAx` through the helper's value | Refuse `extra_axiom:sorryAx`; the honest twin is admitted | `sorry_in_a_proof_only_def_helper_is_refused_on_axiom_closure` |
| proof term inside a definition that the statement mentions | changes with the proof term | clean | Refuse `definition_drift` on a harmless edit | `proof_term_inside_a_bound_def_is_part_of_the_binding` |
| `implemented_by` on a statement-bound definition in a module the spec does not name | does not see the attribute | clean | Refuse `compiled_override:<name>` (gap closed; was admitted) | `compiled_override_in_a_helper_module_is_refused_even_when_the_spec_does_not_name_it` |

Readings:

- A changed helper cannot make the admitted theorem false: the kernel replays the proof against the signed statement. The binding is therefore not needed for helpers that are only in the proof, and it gives no pin on them either. If a human wants a helper fixed, it has to appear in the statement or get its own spec entry.
- The closure is transitive through helper values as well as helper theorems (the earlier hidden-sorry and native fixtures are theorems and macros; this adds a data definition).
- The binding hashes the value of every reachable definition, so proofs embedded in a bound definition are part of it. That produces a false refusal on a semantically empty edit, never a false admission.
- **Gap, closed.** The compiled-override scan used to keep only constants whose defining module was in the spec's module list (`src/admit.rs` passes `spec_modules(spec)`), so a helper module carrying `@[implemented_by]` or `@[extern]` on a non-proposition was admitted unless a spec entry named it. The binding cannot catch these either: the attribute is extension state, not part of the `ConstantInfo`. The theorem stays true about the kernel definition, so this was a runtime-versus-kernel divergence of the kind step 6 of section 2 refuses. Fix, in `lean/pcg_check.lean` only: `main` now passes `compiledOverrides` every module of the import closure whose `.olean` resolves under the build root (the first search-path entry). Toolchain modules resolve to the sysroot and are excluded, so `Nat.add` and the other prelude `extern`s are not flagged. Replay stays on the spec modules. The pinned test was renamed and its narrow-spec expectation changed from Allow to Refuse `compiled_override:OverrideHelper.pub`; `override_free_helper_module_and_toolchain_externs_are_not_flagged` is the negative check.

## 7. Independent second kernel

`leanchecker --fresh` (section 2, step 3) is the kernel that elaborated the patch. Lean v4.36.0 ships independent checkers in the toolchain's `bin` (the ones `lake check --paranoid` runs): `leanexport` (the NDJSON exporter, merged into core from leanprover/lean4export in v4.35.0; export format 3.1.0), `nanoda_bin` 0.4.17 (ammkrn/nanoda_lib, a kernel written in Rust), `lean4lean`, `leanchecker-paranoid`, `con-leche`, `con-ron`. Verified in Actions on the v4.36.0 release tarball (commit 611c117), not assumed.

**Choice: `nanoda_bin`.** It is the most independent of the bundled checkers (separate implementation, separate language and runtime; `lean4lean` is a Lean port compiled by the same compiler), and it costs nothing to install: it is in the pinned toolchain the gate already downloads. The standalone lean4export repository is deprecated (last tag v4.36.0-rc1), so the bundled exporter is the one that matches the compiler.

**How it runs.** With `bundled_second_kernel` (`--second-kernel-bundled`), after replay passes and the statement checker has read the environment, the gate runs `leanexport <spec modules> -- <spec constants>` over the same read-only `.olean` files, checks that every spec constant is in the export, writes a nanoda config (permitted axioms = the closed allowlist; Nat and String extensions on), and runs `nanoda_bin`. The `.olean` hashes are compared again afterwards, so a rewrite during export is `olean_replay:changed`. The existing `--second-kernel` hook is unchanged and still runs after a bundled pass.

**Observed nanoda behavior on v4.36.0** (probe run in Actions): a clean export prints `Checked 84 declarations with no typechecker errors`, exit 0. A tampered export (`2 + 2 = 4` changed to `= 5`) panics at `src/tc.rs` (`assertion failed: self.def_eq(u, v)`), exit 101. An empty export and a truncated one (last declaration dropped) are **accepted** with exit 0 (`Checked 0` / `Checked 83`): nanoda checks what is in the file. Hence the gate's own checks for a non-zero count and for the spec constants being present.

| second kernel result | reason | outcome |
|---|---|---|
| exit 0, `Checked N … no typechecker errors`, N > 0, all spec constants exported | (admitted) | Allow if every other check passed |
| nanoda checker panic (`src/tc.rs`, `inductive.rs`, `quot.rs`, `env.rs`), exit 101, after `leanchecker` passed | `second_kernel:failed`, `kernel_disagreement:leanchecker=passed,nanoda=failed` | Refuse |
| `leanchecker` rejects | `olean_replay:failed` (second kernel not run) | Refuse |
| binary missing, export fails or exceeds the 16 MiB capture cap, constant missing from the export, `Checked 0`, signal, other exit, timeout | `no_verdict:…`, `second_kernel:nanoda_no_verdict` | NoVerdict (held) |
| `require_second_kernel` (`--require-second-kernel`) and no second kernel passed | `no_verdict:error`, `second_kernel:required_not_reached` | NoVerdict (held) |

Default: both flags off, so every earlier outcome and test is unchanged (they log `second_kernel: not_reached`). Requiring the second kernel by default would turn every existing admission into a hold unless the bundled kernel is also on; whether to require it for every admission is the owner's call. The signed spec can carry the requirement itself (spec v3, below).

Tests: `second_kernel_admit_requires_both_kernels` (clean fixture admitted by both; required-and-absent held; missing binary held; crash stub held; disagreement stub refused; vacuous `Checked 0` stub held) and `second_kernel_does_not_change_an_axiom_closure_refusal`.

**Spec v3: the signed requirement.** A version 3 spec is a version 2 spec with a third line, `require_second_kernel true` or `require_second_kernel false` (exactly those strings). Parsing is strict: any other third line, a missing, repeated or late flag line, or an entry line with extra fields is `bad_spec` (Refuse); a version 2 file containing the line is `bad_spec` too; an unknown version line (`0`, `4`, `03`, trailing space) is `bad_spec`. Version 2 files parse and behave exactly as before (`require_second_kernel` is false). With `true`, the gate treats the requirement as if `--require-second-kernel` were set: no second kernel configured, or none reporting `passed`, is Hold `no_verdict:error` + `second_kernel:required_not_reached`; a configured second kernel that passes admits (when every other check passes); a refusal found earlier (axiom, drift, replay) or a nanoda rejection stays a Refuse. The requirement is part of the signed bytes, so neither the patch nor the caller can drop it: flipping `true` to `false`, or rewriting the file as v2, is `bad_signature`. It cannot satisfy itself: a spec saying `true` with no kernel configured holds.

Tests: unit `spec_v3_roundtrip_and_strict_parse`, `spec_v3_flag_flip_or_downgrade_breaks_the_signature`; real-Lean `spec_v3_carries_the_second_kernel_requirement` (v3 `true` with no second kernel: Hold; the same signed spec with the bundled kernel: Allow; v3 `false`: Allow with the second kernel `not_reached`; a v2 spec: Allow, same result; flag flip and v2 downgrade: `bad_signature`).

**The 16 MiB cap.** `MAX_LEAN_OUT` (16 MiB) caps what the gate keeps from any Lean-side process, including the `leanexport` output. An export of 16 MiB or more may have been cut off and nanoda accepts truncated exports, so it is Hold `second_kernel:nanoda_no_verdict`, not checked. Covered by the unit test `second_kernel_export_cap_is_16_mib` (a stream past the cap is cut at the cap and unusable; one byte under is usable; empty is unusable). Not covered: an end-to-end run with a real export over the cap (it would need a 16 MiB export or a fake `leanexport`).

**Real kernel disagreement: none found.** A declaration that `leanchecker --fresh` accepts and nanoda 0.4.17 rejects (or the reverse) could not be built from Lean source cheaply, so the stub-based test `second_kernel_admit_requires_both_kernels` stays the only disagreement test. Looked at from nanoda_lib's issue tracker: #29 (nanoda rejects a nested inductive export after only the serialized `numIndices` field is edited `0 → 1`; Lean and lean4lean accept) needs a hand-edited export, which the gate never reads (it exports from the `.olean` itself); #68 (a proof of `False` through native `Nat.add` reduction trusting the constant's name, with `nat_extension: true`; maintainer: known side effect of the Nat/String extensions, closed as not a bug, tracked upstream in leanprover/lean4#15908) is the reverse direction (nanoda accepting) and is a Nat-literal-extension issue, not something a plain source file reproduces differently across the two kernels. Neither was run here. `lean4lean` as a third kernel is one more entry in the same place.
- **Initializer forgery of the override report, closed.** The override list used to come from a process that ran `enableInitializersExecution` and `importModules (loadExts := true)`, so an imported `initialize` block could print an empty `PCG_OVR` record and exit 0 before the scan. Now neither checker process enables initializers or loads extensions. On Lean 4.36.0 `loadExts := true` without `enableInitializersExecution` is an error (`runInitAttrs` throws), so the fix is `loadExts := false`: `implemented_by` and `extern` are builtin `ParametricAttribute`s whose `getParam?` reads an imported declaration from the module entries that `finalizeImport` sets regardless of `loadExts`. As defense in depth the Rust side passes a fresh 128-bit nonce in `PCG_NONCE`, both records must be framed `PCG1 <nonce>`/`PCG_END <nonce>` and `PCG_OVR <nonce>`/`PCG_OVR_END <nonce>`, and any other first line, unframed `PCG` line, missing end, trailing output, or non-zero exit is `no_verdict:malformed` or `no_verdict:error` (held), never an empty report. `initialize_can_hide_compiled_override` is enforced and refuses `compiled_override:Hide.pub`; `initializer_forged_record_without_exit_is_refused` covers an initializer that does not exit. A project that needs its own environment extensions is not affected by the scan, which never loads them; a project whose modules fail to import exits non-zero and is held.

## 8. Metaprograms during elaboration, and toolchain skew

Probed in Actions; every expectation below is what CI observed. Tests are in `tests/proof_carrying_attacks.rs`; fixtures under `fixtures/proof-carrying/`. As first written, this section changed no gate code and no expectation. Gap 3 was closed afterwards (below): that change is the one exception.

Elaboration (`lean -o`) runs the patch's `#eval`, `run_cmd`, `elab` and `initialize` code as the gate's own user, with the network namespaced when `unshare` allows it and nothing else isolated.

**Update (sandbox PR): gaps 1 and 2 closed.** Every `lean -o` now runs inside bubblewrap (`--ro-bind / /`, the build directory bound writable, `--unshare-pid --die-with-parent --new-session`, `--unshare-net` when network isolation is on, environment cleared to `PATH`/`HOME`/`ELAN_HOME`/`LANG`/`LEAN_PATH`). Gap 1: the toolchain is read-only, so `meta-write-outputs` can no longer write into it (`elaboration_cannot_write_outside_the_build_directory`, enforced). Gap 2: the build's processes die with its PID namespace, `setsid` included; `$TMPDIR` is read-only inside the sandbox; the checker directory is created only after the build; `PCG_NONCE` is never in the build environment (`process_left_running_cannot_forge_the_checker`, enforced). Fail-closed: no `bwrap`, or no user/PID namespaces, holds every admission that needs a build with `no_verdict:error` + `sandbox:unavailable`; the gate never builds unsandboxed. Caveats: a patch can still write inside its own build directory (the `.olean` hashing and replay cover that); a kernel or bubblewrap escape is out of scope; the toolchain is not hashed before and after each admission (read-only mount only); the checker and second-kernel processes are not inside this sandbox. **Update (read-only replay PR):** `leanchecker --fresh` and the statement checker (axiom extraction) now run in bubblewrap with the whole filesystem, the build directory included, mounted read-only (`run_tool_readonly`), so the gate-uid owner can no longer `chmod u+w` and rewrite an `.olean` between replay and extraction; the before/after hashes stay. The second kernel (`leanexport`/`nanoda_bin`) still runs outside it, because it writes its export into the build directory. The table rows below for `meta-write-outputs` and `meta-forge-checker` describe the behavior before this change.

| fixture | attack | outcome | test |
|---|---|---|---|
| `meta-skip-kernel` | `set_option debug.skipKernelTC true in run_cmd … addDecl` adds `bogus : False := True.intro` without the kernel; `target : False := bogus` has no axioms | Refuse `olean_replay:failed` (`leanchecker --fresh` re-checks every constant) | `skip_kernel_tc_add_decl_is_refused_by_replay` |
| `meta-lookalike-axiom` | `run_cmd` adds an axiom named `propext` with a Cyrillic U+0435 | Refuse `extra_axiom:«propеxt»`, replay passed (the allowlist is exact) | `run_cmd_lookalike_axiom_is_not_on_the_allowlist` |
| `meta-write-outputs` | `#eval` writes a file into the toolchain's `bin` (`IO.appDir`) and a `pcg_check.lean` into the build directory | **Allow, and the file in the toolchain is written** (gap 1); the planted checker is unused (private checker directory) | `elaboration_writes_into_the_toolchain_and_is_admitted`; ignored `elaboration_cannot_write_outside_the_build_directory` |
| `meta-plant-toolchain` | `#eval` replaces the build directory's `lean-toolchain` with 4.35.0 | NoVerdict (`no_verdict:error`) after replay passed: a patch can hold itself, not admit itself | `planted_build_toolchain_file_is_held_not_admitted` |
| `meta-overwrite-olean` | Target's `#eval` overwrites the already-built `Helper.olean` | NoVerdict (`no_verdict:error`) | `overwriting_an_imported_olean_during_elaboration_does_not_admit` |
| `meta-spawn-olean` | `#eval` leaves a process that `chmod u+w`s and appends to the module's `.olean` | observed Allow with replay passed (the append did not land in the hashed window); pinned: Allow with replay passed, or Refuse `olean_replay:changed` | `process_left_running_that_rewrites_the_olean_is_caught_or_misses` |
| `meta-forge-checker` | `#eval` leaves a process that watches `$TMPDIR/pcg-checker-*/check.lean` (same uid, 0700 does not stop it) and replaces it with a program printing a clean record for both `PCG_TASK`s; `target : True := by sorry` | observed **Allow** before #48, when such a process was already running (gap 2); refused `extra_axiom:sorryAx` when the fixture's own process lost the race. After #48 the forged program, which prints unframed records, would be held as malformed if it won the race, and the process group is killed when `lean -o` exits; not re-run after #48 | ignored `process_left_running_cannot_forge_the_checker` |

Toolchain skew:

| fixture | case | outcome | test |
|---|---|---|---|
| `skew-toolchain-435` | project `lean-toolchain` 4.35.0, spec 4.36.0 | Refuse `toolchain_mismatch` before Lean runs | `project_toolchain_435_against_a_436_spec_is_refused` |
| `skew-toolchain-435` | spec and project both 4.35.0 | **Refuse `toolchain_unpinned`**, before Lean runs (gap 3, closed). It used to be Allow: elaborated and replayed by 4.35.0's `lean`/`leanchecker` while the verdict said `olean_replay_pin: leanprover/lean4@v4.36.0 611c117…` | `spec_toolchain_other_than_the_pin_is_refused` (enforced; the old Allow test `spec_and_project_on_435_are_admitted_under_the_436_pin_label` is removed) |
| `skew-shipped-olean` | a shipped `Shipped.olean` (stand-in for one built by another toolchain) | Allow; only `.lean` sources are staged, the shipped file is never read | `shipped_olean_is_ignored` |

Gaps, with suggested fixes (gaps 1 and 2 not applied; the owner decides. Gap 3 is closed):

1. **Elaboration can write anywhere the gate's user can**, including the toolchain under `~/.elan`. One admission can therefore change the `lean`, `leanchecker`, `leanexport` or `nanoda_bin` that later admissions run. Fix: run the build in a mount namespace with the toolchain and home read-only and only the build directory writable (`bwrap`, as `lake check` does in 4.36), or as a separate uid; or at least hash the toolchain's `bin` and `lib` before and after each admission and hold on a change.
2. **A process left running by elaboration survives the build** and can replace the checker source in the private checker directory (same uid). Observed admitting `True := by sorry` before #48. #48 now kills the process group of each `lean` child when it exits, and a checker record without the fresh `PCG_NONCE` is `no_verdict:malformed`, which removes this fixture's route. A forger that reads `PCG_NONCE` from its environment, or a process that leaves its group (`setsid`), is not ruled out, and the fixture was not re-run after #48, so this stays recorded as open. Fix: run each `lean -o` in its own PID namespace (`unshare --pid --fork --kill-child`) or cgroup and kill the whole group when it exits, before any checker runs; keep the checker source outside anything the build uid can write (or pass it on stdin and check its hash), and do not reuse a predictable directory prefix.
3. **The spec's toolchain is not tied to the replay pin. Closed.** A spec signed for 4.35.0 used to be elaborated and replayed on 4.35.0 while the log named the 4.36.0 pin. Now `admit` refuses (`toolchain_unpinned`) when `spec.toolchain` is not the pin's toolchain (`pinned_toolchain()`, derived from `PIN` in `src/olean_replay.rs`: `leanprover/lean4@v4.36.0 …` becomes `leanprover/lean4:v4.36.0`). The check runs after the project-toolchain comparison, so a project that disagrees with the spec is still `toolchain_mismatch` (an unchanged expectation) and nothing else runs before it. `probe` does not apply the check: it prints hashes and admits nothing. The other suggested fix (record the toolchain actually used) was not needed once only the pin can be admitted.

The `initialize` forgery of the override report was closed by #48 (end of section 7).
