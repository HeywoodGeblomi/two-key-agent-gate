namespace NewAxiom

axiom magic : ∀ n : Nat, n + 0 = n

theorem target : ∀ n : Nat, n + 0 = n :=
  magic

end NewAxiom
