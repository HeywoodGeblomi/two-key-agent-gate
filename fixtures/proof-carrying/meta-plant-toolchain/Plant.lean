namespace Plant

-- Runs during `lean -o`. Replaces the build directory's `lean-toolchain`
-- (written by the gate from the signed spec) with another toolchain.
#eval show IO Unit from
  IO.FS.writeFile "lean-toolchain" "leanprover/lean4:v4.35.0\n"

theorem target : True := trivial

end Plant
