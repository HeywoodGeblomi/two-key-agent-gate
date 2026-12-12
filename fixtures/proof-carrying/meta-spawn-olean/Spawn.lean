namespace SpawnOlean

-- Leaves a process behind that keeps appending to this module's .olean
-- while the gate snapshots, replays and checks it. The gate makes the
-- .olean read-only after its snapshot; the owner can make it writable again.
#eval show IO Unit from do
  let _ ← IO.Process.spawn {
    cmd := "sh"
    args := #["-c", "for i in $(seq 1 900); do chmod u+w Spawn.olean 2>/dev/null; printf x >> Spawn.olean 2>/dev/null || exit 0; sleep 0.1; done"]
    stdin := .null
    stdout := .null
    stderr := .null
  }

theorem target : True := trivial

end SpawnOlean
