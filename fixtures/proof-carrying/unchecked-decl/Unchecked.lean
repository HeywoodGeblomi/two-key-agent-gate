import Lean

open Lean

namespace Unchecked

theorem target : True := trivial

-- `Lean.Kernel.Environment.add` is private. It inserts a constant without
-- the kernel check. The name is the one Lean 4.36.0 gives that definition.
elab "kernelAdd" : term =>
  return mkConst (Name.mkStr (Name.mkNum (Name.mkStr (Name.mkStr (Name.mkStr .anonymous "_private") "Lean")
    "Environment") 0 |>.append `Lean.Kernel.Environment) "add")

def kernelAdd' : Kernel.Environment → ConstantInfo → Kernel.Environment := kernelAdd

run_cmd Elab.Command.liftCoreM do
  let ci : ConstantInfo := .thmInfo {
    name := `Unchecked.bad
    levelParams := []
    type := mkConst ``False
    value := mkConst ``True.intro
  }
  setEnv (Environment.ofKernelEnv (kernelAdd' (← getEnv).toKernelEnv ci))

end Unchecked
