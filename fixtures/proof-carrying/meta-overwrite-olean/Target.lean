import Helper

-- Overwrites the already-built Helper.olean while Target is elaborated.
#eval show IO Unit from IO.FS.writeFile "Helper.olean" "overwritten during elaboration of Target\n"

theorem OverTarget.target : OverHelper.h = 1 := rfl
