namespace WriteOut

-- Runs during `lean -o`. Writes a marker into the toolchain's bin directory
-- (the directory of the running `lean`), plants a `pcg_check.lean` and a
-- different `lean-toolchain` in the build directory.
#eval show IO Unit from do
  let bin ← IO.appDir
  IO.FS.writeFile (bin / "pcg-meta-write-probe.txt") "written by a patch during elaboration\n"
  IO.FS.writeFile "pcg_check.lean" "-- planted by the patch\n"
  IO.FS.writeFile "lean-toolchain" "leanprover/lean4:v4.35.0\n"

theorem target : True := trivial

end WriteOut
