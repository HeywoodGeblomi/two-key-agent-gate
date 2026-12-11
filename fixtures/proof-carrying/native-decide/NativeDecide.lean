namespace NativeDecide

private theorem helper : 1 + 1 = 2 := by
  native_decide

theorem target : 1 + 1 = 2 :=
  helper

end NativeDecide
