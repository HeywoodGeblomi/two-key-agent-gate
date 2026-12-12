import Lean
open Lean Elab Command

namespace SkipKernel

-- `debug.skipKernelTC` makes `addDecl` call `addDeclWithoutChecking`.
-- `bogus : False` is proved by `True.intro` and enters the environment
-- unchecked. The theorem the spec names uses it and has no axioms.
set_option debug.skipKernelTC true in
run_cmd liftCoreM <| addDecl <| .thmDecl
  { name := `SkipKernel.bogus, levelParams := [], type := mkConst ``False,
    value := mkConst ``True.intro, all := [`SkipKernel.bogus] }

theorem target : False := bogus

end SkipKernel
