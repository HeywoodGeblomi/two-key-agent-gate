namespace BoundProof

def pos : { n : Nat // 0 < n } := ⟨1, by omega⟩

theorem target : pos.val = 1 := rfl

end BoundProof
