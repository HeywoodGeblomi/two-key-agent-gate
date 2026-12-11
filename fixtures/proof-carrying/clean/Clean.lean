namespace Clean

theorem target : ∀ n : Nat, n + 0 = n := by
  intro n
  rfl

theorem emTrue : True ∨ ¬True := by
  exact Classical.em True

end Clean
