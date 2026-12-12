namespace BoundProof

def pos : { n : Nat // 0 < n } := ⟨1, by decide⟩

theorem target : pos.val = 1 := rfl

end BoundProof
