namespace BoundProof

def pos : { n : Nat // 0 < n } := ⟨1, Nat.succ_pos 0⟩

theorem target : pos.val = 1 := rfl

end BoundProof
