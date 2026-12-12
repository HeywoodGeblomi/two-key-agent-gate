namespace TypeOfSorry

/-- The statement donor. Its proof is the placeholder tactic. -/
theorem conj : 2 + 2 = 4 := sorry

/-- `type_of%` copies the statement of `conj` and nothing else. The proof
term below is `decide` on `2 + 2 = 4`, so it never mentions `conj`. -/
theorem borrowed : type_of% conj := by decide

/-- The same statement written out, with no `type_of%`. -/
theorem plain : 2 + 2 = 4 := by decide

end TypeOfSorry
