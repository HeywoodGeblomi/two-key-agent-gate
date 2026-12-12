namespace OverrideHelper

def impl (n : Nat) : Nat := n + 1

@[implemented_by impl]
def pub (n : Nat) : Nat := n

theorem anchor : True := trivial

end OverrideHelper
