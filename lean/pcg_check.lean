/-
Proof-carrying checker. Run by `two-key-gate admit`, not by the project.

Prints, for each constant named on the command line, the axiom closure from
`Lean.collectAxioms` and a canonical rendering of that constant's type
(the elaborated statement). The rendering is a complete fold of `Lean.Expr`
and `Lean.Level`: every constructor and every field, including binder names,
`BinderInfo`, universe levels, literals, projections, and `MData`. It is not
a pretty-printer, so delaboration options cannot hide a field.

The gate hashes those bytes. This process only prints them.

Imports are loaded with `importModules` and `loadExts := false`. Environment
extensions stay at their initial state, so initializers stored in the
imported oleans are not run again here. `collectAxioms` then walks the
constant bodies that are actually in the environment. With the extension
cache empty, an imported theorem is not replaced by a precomputed axiom list
from the olean header.
-/
import Lean

open Lean

namespace Pcg

def quoteAtom (s : String) : String := Id.run do
  let mut out := "\""
  for c in s.toList do
    if c == '\\' then
      out := out ++ "\\\\"
    else if c == '"' then
      out := out ++ "\\\""
    else if c == '\n' then
      out := out ++ "\\n"
    else if c == '\r' then
      out := out ++ "\\r"
    else if c == '\t' then
      out := out ++ "\\t"
    else if c.val < 0x20 then
      let n := c.val.toNat
      let digits := "0123456789abcdef".toList
      let d0 := digits[n / 4096]!
      let d1 := digits[(n / 256) % 16]!
      let d2 := digits[(n / 16) % 16]!
      let d3 := digits[n % 16]!
      out := out ++ "\\u" ++ d0.toString ++ d1.toString ++ d2.toString ++ d3.toString
    else
      out := out.push c
  out ++ "\""

def canonName (n : Name) : String :=
  quoteAtom n.toString

partial def canonLevel : Level → String
  | .zero => "zero"
  | .succ u => s!"(succ {canonLevel u})"
  | .max a b => s!"(max {canonLevel a} {canonLevel b})"
  | .imax a b => s!"(imax {canonLevel a} {canonLevel b})"
  | .param n => s!"(param {canonName n})"
  | .mvar id => s!"(mvar {canonName id.name})"

def canonBi : BinderInfo → String
  | .default => "default"
  | .implicit => "implicit"
  | .strictImplicit => "strictImplicit"
  | .instImplicit => "instImplicit"

partial def canonDataValue : DataValue → String
  | .ofString s => s!"(string {quoteAtom s})"
  | .ofBool b => s!"(bool {b})"
  | .ofName n => s!"(name {canonName n})"
  | .ofNat n => s!"(nat {n})"
  | .ofInt i => s!"(int {i})"
  | .ofSyntax stx => s!"(syntax {quoteAtom (toString stx)})"

def canonMData (m : MData) : String :=
  let parts := m.entries.map fun (k, v) => s!"({canonName k} {canonDataValue v})"
  "(" ++ String.intercalate " " parts ++ ")"

/-- Canonical text of a kernel expression. One line, no notation. -/
partial def canonExpr : Expr → String
  | .bvar i => s!"(bvar {i})"
  | .fvar id => s!"(fvar {canonName id.name})"
  | .mvar id => s!"(mvar {canonName id.name})"
  | .sort u => s!"(sort {canonLevel u})"
  | .const n us =>
    let lvls := us.map canonLevel
    s!"(const {canonName n} [{String.intercalate " " lvls}])"
  | .app f a => s!"(app {canonExpr f} {canonExpr a})"
  | .lam n t b bi => s!"(lam {canonName n} {canonExpr t} {canonExpr b} {canonBi bi})"
  | .forallE n t b bi => s!"(forall {canonName n} {canonExpr t} {canonExpr b} {canonBi bi})"
  | .letE n t v b nd => s!"(let {canonName n} {canonExpr t} {canonExpr v} {canonExpr b} {nd})"
  | .lit (.natVal n) => s!"(lit nat {n})"
  | .lit (.strVal s) => s!"(lit str {quoteAtom s})"
  | .mdata d e => s!"(mdata {canonMData d} {canonExpr e})"
  | .proj n i e => s!"(proj {canonName n} {i} {canonExpr e})"

def parseName (s : String) : Name :=
  (s.splitOn ".").foldl (init := Name.anonymous) fun n part => Name.mkStr n part

def emit (name : String) (missing : Bool) (axioms : Array Name) (statement : String) : IO Unit := do
  let axs := axioms.map fun n => Json.str n.toString
  let j := Json.mkObj [
    ("theorem", Json.str name),
    ("missing", toJson missing),
    ("axioms", Json.arr axs),
    ("statement", Json.str statement),
  ]
  IO.println j.compress

end Pcg

def splitDash : List String → Option (List String × List String)
  | [] => none
  | "--" :: rest => some ([], rest)
  | h :: t =>
    match splitDash t with
    | none => none
    | some (mods, consts) => some (h :: mods, consts)

/-- `lean --run file -- args` forwards the separator as the first argument. -/
def dropRunnerDash : List String → List String
  | "--" :: rest => rest
  | xs => xs

def main (args : List String) : IO UInt32 := do
  let root :: rest := dropRunnerDash args
    | IO.eprintln "usage: pcg_check <root> <mod>... -- <const>..."
      return 1
  let some (mods, consts) := splitDash rest
    | IO.eprintln "missing --"
      return 1
  if consts.isEmpty then
    IO.eprintln "no constants"
    return 1
  initSearchPath (← findSysroot) [root]
  let imports := mods.toArray.map fun m => { module := Pcg.parseName m : Import }
  let env ← importModules imports {} (loadExts := false)
  let env := env.setExporting false
  let ctx : Core.Context := { fileName := "<pcg>", fileMap := default }
  let state : Core.State := { env }
  IO.println "PCG1"
  for c in consts do
    let n := Pcg.parseName c
    match env.find? n with
    | none =>
      Pcg.emit c true #[] ""
    | some info =>
      let (axs, _) ← Lean.Core.CoreM.toIO (collectAxioms n) ctx state
      Pcg.emit c false axs (Pcg.canonExpr info.type)
  IO.println "PCG_END"
  return 0
