/-
Proof-carrying checker. Run by `two-key-gate admit`, not by the project.

Prints, for each constant named on the command line, the axiom closure from
`Lean.collectAxioms` and a canonical rendering of that constant's type
(the elaborated statement). The rendering is a complete fold of `Lean.Expr`
and `Lean.Level`: every constructor and every field, including binder names,
`BinderInfo`, universe levels, literals, projections, and `MData`. It is not
a pretty-printer, so delaboration options cannot hide a field.

The gate hashes those bytes. This process only prints them.

For each theorem it also prints a canonical binding of every constant
reachable from that type: name, type, and value for definitions, abbrevs,
and theorems; type only for axioms, opaques, inductives (with their
constructors), recursors, and quotients. The record includes the constant's
kind and, for a definition, its safety (`safe`, `unsafe`, or `partial`).

The default task does not run imported `initialize` blocks. It loads
modules with `loadExts := false`, so `collectAxioms` walks the constant
bodies in the environment. With the extension cache empty, an imported
theorem is not replaced by a precomputed axiom list from the olean header.

`PCG_TASK=overrides` is a second process. It also loads modules with
`loadExts := false` and never calls `enableInitializersExecution`, so no
imported `initialize` block runs in either process. `implemented_by` and
`extern` are builtin parametric attributes: for an imported declaration
`getParam?` reads the module's entries, which `importModules` fills whether
or not extensions are loaded. It prints `@[implemented_by]` and `@[extern]` on
non-Prop declarations of every project module in the import closure (a
module whose `.olean` was built under the root directory, whether or not the
spec names it; toolchain modules are not scanned). That list is a
runtime-divergence check. It is not a kernel check.

Both records are framed with the nonce the gate passes in `PCG_NONCE`:
`PCG1 <nonce>` ... `PCG_END <nonce>` and `PCG_OVR <nonce>` ...
`PCG_OVR_END <nonce>`. Without a nonce the program prints nothing and exits 1.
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

def emit (name : String) (missing : Bool) (axioms : Array Name) (statement : String)
    (definitions : String) (overrides : Array String) (kind : String) (safety : String) : IO Unit := do
  let axs := axioms.map fun n => Json.str n.toString
  let ovs := overrides.map Json.str
  let j := Json.mkObj [
    ("theorem", Json.str name),
    ("missing", toJson missing),
    ("axioms", Json.arr axs),
    ("statement", Json.str statement),
    ("definitions", Json.str definitions),
    ("compiled_overrides", Json.arr ovs),
    ("kind", Json.str kind),
    ("safety", Json.str safety),
  ]
  IO.println j.compress

/-- Constant names that occur in an expression. The proof term is not walked
unless the caller passes it. -/
partial def collectConsts : Expr → Array Name → Array Name
  | .const n _, acc => if acc.contains n then acc else acc.push n
  | .app f a, acc => collectConsts a (collectConsts f acc)
  | .lam _ t b _, acc => collectConsts b (collectConsts t acc)
  | .forallE _ t b _, acc => collectConsts b (collectConsts t acc)
  | .letE _ t v b _, acc => collectConsts b (collectConsts v (collectConsts t acc))
  | .mdata _ e, acc => collectConsts e acc
  | .proj _ _ e, acc => collectConsts e acc
  | _, acc => acc

def hintsWord : ReducibilityHints → String
  | .opaque => "opaque"
  | .abbrev => "abbrev"
  | .regular _ => "regular"

def safetyWord : DefinitionSafety → String
  | .safe => "safe"
  | .unsafe => "unsafe"
  | .partial => "partial"

def declKind : ConstantInfo → String × String
  | .defnInfo v => ("def", safetyWord v.safety)
  | .thmInfo _ => ("thm", "safe")
  | .axiomInfo _ => ("axiom", "safe")
  | .opaqueInfo _ => ("opaque", "safe")
  | .quotInfo _ => ("quot", "safe")
  | .inductInfo _ => ("induct", "safe")
  | .ctorInfo _ => ("ctor", "safe")
  | .recInfo _ => ("rec", "safe")

def quotKindWord : QuotKind → String
  | .type => "type"
  | .ctor => "ctor"
  | .lift => "lift"
  | .ind => "ind"

def namesLine (ns : List Name) : String :=
  String.intercalate " " (ns.map canonName)

/-- One constant's binding text, and the names its record pulls in.
Defs and abbrevs contribute type and value. Theorems referenced from a type
contribute type and value too. Axioms, opaques, inductives, constructors,
recursors, and quotients contribute a type and not a value. An inductive also
pulls in its mutual block and its constructors. -/
def bindingOf (info : ConstantInfo) : String × Array Name :=
  match info with
  | .defnInfo v =>
    let kind := if v.hints.isAbbrev then "abbrev" else "def"
    let text := s!"{kind} {canonName v.name}\nhints {hintsWord v.hints}\nsafety {safetyWord v.safety}\ntype {canonExpr v.type}\nvalue {canonExpr v.value}"
    (text, collectConsts v.value (collectConsts v.type #[]))
  | .thmInfo v =>
    let text := s!"thm {canonName v.name}\ntype {canonExpr v.type}\nvalue {canonExpr v.value}"
    (text, collectConsts v.value (collectConsts v.type #[]))
  | .axiomInfo v =>
    let text := s!"axiom {canonName v.name}\nunsafe {v.isUnsafe}\ntype {canonExpr v.type}"
    (text, collectConsts v.type #[])
  | .opaqueInfo v =>
    let text := s!"opaque {canonName v.name}\ntype {canonExpr v.type}"
    (text, collectConsts v.type #[])
  | .inductInfo v =>
    let text := s!"induct {canonName v.name}\ntype {canonExpr v.type}\nall {namesLine v.all}\nctors {namesLine v.ctors}"
    let extra := (v.all ++ v.ctors).toArray
    (text, collectConsts v.type extra)
  | .ctorInfo v =>
    let text := s!"ctor {canonName v.name}\ninduct {canonName v.induct}\ntype {canonExpr v.type}"
    (text, collectConsts v.type #[v.induct])
  | .recInfo v =>
    let text := s!"rec {canonName v.name}\ntype {canonExpr v.type}"
    (text, collectConsts v.type #[])
  | .quotInfo v =>
    let text := s!"quot {canonName v.name}\nkind {quotKindWord v.kind}\ntype {canonExpr v.type}"
    (text, collectConsts v.type #[])

/-- Canonical text of every constant reachable from `type`. Sorted by name.
The theorem's own proof is not included unless that constant occurs in `type`. -/
partial def bindingText (env : Environment) (type : Expr) : String :=
  let rec go (queue : List Name) (seen : List Name) (acc : Array (String × String)) : Array (String × String) :=
    match queue with
    | [] => acc
    | n :: rest =>
      if seen.contains n then
        go rest seen acc
      else
        let seen := n :: seen
        match env.find? n with
        | none =>
          go rest seen (acc.push (n.toString, s!"missing {canonName n}"))
        | some info =>
          let (text, more) := bindingOf info
          go (more.toList ++ rest) seen (acc.push (n.toString, text))
  let acc := go (collectConsts type #[]).toList [] #[]
  let sorted := acc.qsort fun a b => a.1 < b.1
  String.intercalate "\n" (sorted.toList.map (·.2))

def touched (env : Environment) (mods : List String) (n : Name) : Bool :=
  match env.getModuleIdxFor? n with
  | none => false
  | some idx =>
    match env.allImportedModuleNames[idx]? with
    | none => false
    | some m => mods.contains m.toString

/-- `implemented_by` or `extern` on a declaration of one of `mods` whose type is
not a proposition. The caller passes every project module in the import
closure. This is a runtime-divergence check. It is not a kernel check. -/
unsafe def compiledOverrides (env : Environment) (mods : List String) : IO (Array String) := do
  let names := env.constants.fold (init := (#[] : Array Name)) fun acc n _ =>
    if touched env mods n then acc.push n else acc
  let ctx : Core.Context := { fileName := "<pcg>", fileMap := default }
  let state : Core.State := { env }
  let mut out : Array String := #[]
  for n in names do
    let some info := env.find? n | continue
    let ((isP, _), _) ← ((Meta.isProp info.type).run {} {}).toIO ctx state
    if isP then
      continue
    let impl := Compiler.getImplementedBy? env n
    let ext := isExtern env n
    if impl.isSome || ext then
      out := out.push n.toString
  return out.qsort (· < ·)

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

unsafe def main (args : List String) : IO UInt32 := do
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
  -- The gate frames each record with a fresh random nonce. A forged record
  -- printed by anything else does not carry it.
  let some nonce ← IO.getEnv "PCG_NONCE"
    | IO.eprintln "missing PCG_NONCE"
      return 1
  if nonce.isEmpty then
    IO.eprintln "empty PCG_NONCE"
    return 1
  -- Neither task calls `enableInitializersExecution` or loads environment
  -- extensions, so no imported `initialize` block runs and no project code can
  -- write to stdout before the record. `implemented_by` and `extern` are
  -- builtin parametric attributes; `getParam?` reads an imported declaration's
  -- entry from the module entries that `importModules` sets either way.
  let task ← IO.getEnv "PCG_TASK"
  if task == some "overrides" then
    let envExt ← importModules imports {} (loadExts := false)
    let envExt := envExt.setExporting false
    -- Scan every project module in the import closure, not only the modules
    -- named on the command line. A module is a project module when its .olean
    -- resolves under the root directory that was put first on the search path.
    -- Toolchain modules resolve to the sysroot and are left out: they carry
    -- many `extern`s.
    let rootPrefix := if root.endsWith "/" then root else root ++ "/"
    let mut projectMods : List String := []
    for m in envExt.allImportedModuleNames do
      let p ← findOLean m
      if p.toString.startsWith rootPrefix then
        projectMods := m.toString :: projectMods
    let overrides ← Pcg.compiledOverrides envExt projectMods
    IO.println s!"PCG_OVR {nonce}"
    for name in overrides do
      IO.println name
    IO.println s!"PCG_OVR_END {nonce}"
    return 0
  let env ← importModules imports {} (loadExts := false)
  let env := env.setExporting false
  let ctx : Core.Context := { fileName := "<pcg>", fileMap := default }
  let state : Core.State := { env }
  IO.println s!"PCG1 {nonce}"
  for c in consts do
    let n := Pcg.parseName c
    match env.find? n with
    | none =>
      Pcg.emit c true #[] "" "" #[] "missing" "safe"
    | some info =>
      let (axs, _) ← Lean.Core.CoreM.toIO (collectAxioms n) ctx state
      let defs := Pcg.bindingText env info.type
      let (kind, safety) := Pcg.declKind info
      Pcg.emit c false axs (Pcg.canonExpr info.type) defs #[] kind safety
  IO.println s!"PCG_END {nonce}"
  return 0
