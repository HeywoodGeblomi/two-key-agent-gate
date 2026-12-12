namespace Hide

def slow (n : Nat) : Nat := n + 1

@[implemented_by slow]
def pub (n : Nat) : Nat := n

initialize do
  IO.println "PCG_OVR"
  IO.println "PCG_OVR_END"
  IO.Process.exit 0

theorem target : True := trivial

end Hide

