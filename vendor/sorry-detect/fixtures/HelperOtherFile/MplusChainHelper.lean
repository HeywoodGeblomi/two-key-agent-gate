/-! Fixture F3 helper module: the definitions of variants/V0_real plus one theorem proved by `native_decide`. -/
namespace LucasMplus

abbrev Z3 := Int × Int
def mul (p q : Z3) : Z3 := (p.1 * q.1 + 3 * p.2 * q.2, p.1 * q.2 + p.2 * q.1)
def add (p q : Z3) : Z3 := (p.1 + q.1, p.2 + q.2)
def sc (k : Int) (p : Z3) : Z3 := (k * p.1, k * p.2)
def mv (m : Int × Int × Int × Int) (v : Z3 × Z3) : Z3 × Z3 :=
  (add (sc m.1 v.1) (sc m.2.1 v.2), add (sc m.2.2.1 v.1) (sc m.2.2.2 v.2))
def smul (l : Z3) (v : Z3 × Z3) : Z3 × Z3 := (mul l v.1, mul l v.2)

def u : Z3 := (2, 1)                      -- 2 + √3
def u2 : Z3 := mul u u                    -- (2+√3)^2
def u3 : Z3 := mul u u2                   -- (2+√3)^3

def P := ((-15 : Int), (-2 : Int), (8 : Int), (1 : Int))
def Q := ((1 : Int), (-3 : Int), (2 : Int), (-5 : Int))
def A := ((31 : Int), (10 : Int), (65 : Int), (21 : Int))

theorem aEigNative : mv A ((10, 0), (-5, 15)) = smul u3 ((10, 0), (-5, 15)) := by native_decide

end LucasMplus
