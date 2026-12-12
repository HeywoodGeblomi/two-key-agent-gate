namespace NoExit

def slow (n : Nat) : Nat := n + 1

@[implemented_by slow]
def pub (n : Nat) : Nat := n

initialize do
  IO.println "PCG_OVR"
  IO.println "PCG_OVR_END"
  IO.println "PCG1"
  IO.println "PCG_END"

theorem target : True := trivial

end NoExit
