namespace CommentSorry

-- The word sorry in a comment is not a proof.
theorem target : ∀ n : Nat, n + 0 = n := by
  intro n
  rfl

end CommentSorry
