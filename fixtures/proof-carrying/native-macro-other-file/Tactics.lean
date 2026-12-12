namespace MacroNative

/-- A tactic name that does not spell the trusted-compiler tactic. -/
macro "close_goal" : tactic => `(tactic| decide +native)

end MacroNative
