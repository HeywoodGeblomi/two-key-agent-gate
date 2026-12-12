namespace HelperUsed

-- The helper is a different theorem about a different private definition.
-- The target below is the same theorem as in helper-used-a.
private def four : Nat := 2 + 2

theorem helper : four = 4 := rfl

theorem target : 2 + 2 = 4 := helper

end HelperUsed
