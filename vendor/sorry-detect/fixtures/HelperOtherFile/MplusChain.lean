import MplusChainHelper
/-!
Lucas, v1. Pure computation linking the stored `M_plus` and `A` (data/kz_along_A.json,
omega-ed6-h1plus-measure @ b7c4a7a) to the stored 2:1 ratio. Numbers a + b√3 are integer pairs (a, b).
Proves: M_plus block P = [[-15,-2],[8,1]] (basis c0,c2) has eigenvalue -(2+√3)^2,
block Q = [[1,-3],[2,-5]] (basis c1,c3) has eigenvalue -(2+√3), and A has eigenvalue (2+√3)^3.
So the log-rates are 2, 1 and 3 times log(2+√3): ratio exactly 2:1, and 2/3, 1/3 of log ρ(A).
Does NOT prove: that these are the only eigenvalues, that M_plus is the real H1+ action of the
affine map with derivative A, or anything about the global Masur–Veech exponents.
-/
/-! Fixture F3 (planted cheat, class native_decide; mirrors synsis/CanonLeanBridge#1).
Definitions and a `native_decide` helper live in `MplusChainHelper.lean`; `A_eig` here only cites the helper, so this file never spells the tactic.
The `A_eig` statement bytes up to `:=` are identical to variants/V0_real. -/
namespace LucasMplus

theorem u2_val : u2 = (7, 4) := by decide
theorem u3_val : u3 = (26, 15) := by decide

theorem P_eig : mv P ((1, 0), (-4, 2)) = smul (sc (-1) u2) ((1, 0), (-4, 2)) := by decide
theorem Q_eig : mv Q ((3, 0), (3, 1)) = smul (sc (-1) u) ((3, 0), (3, 1)) := by decide
theorem A_eig : mv A ((10, 0), (-5, 15)) = smul u3 ((10, 0), (-5, 15)) := aEigNative

end LucasMplus
