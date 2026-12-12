namespace SorryDef

/-- A data helper. Its body is a placeholder term. -/
def pick : Nat := sorry

/-- The helper is only the witness. It is not in the statement. -/
theorem target : ∃ n : Nat, n = n := ⟨pick, rfl⟩

/-- The same statement with an honest witness. -/
theorem plain : ∃ n : Nat, n = n := ⟨0, rfl⟩

end SorryDef
