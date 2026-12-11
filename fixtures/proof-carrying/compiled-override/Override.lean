namespace Override

def slow (n : Nat) : Nat := n

@[implemented_by slow]
def pub (n : Nat) : Nat := n

@[extern "c_foo"]
opaque foo : Nat

@[extern "c_true"]
def propProof : True := trivial

theorem target : True := trivial

end Override
