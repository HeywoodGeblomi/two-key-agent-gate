import Lean
open Lean Elab Command

-- An axiom added by `run_cmd` whose name is `propext` with a Cyrillic
-- U+0435 in place of the Latin e.
run_cmd liftCoreM <| addDecl <| .axiomDecl
  { name := Name.mkSimple "propеxt", levelParams := [], type := mkConst ``False,
    isUnsafe := false }

theorem Lookalike.target : False := «propеxt»
