namespace Helper

def slow (n : Nat) : Nat := n + 1

@[implemented_by slow]
def pub (n : Nat) : Nat := n

end Helper

