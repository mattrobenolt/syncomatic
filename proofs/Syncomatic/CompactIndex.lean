import Syncomatic.Row

/-!
# Compact index

The reference index maps every `(path, device)` pair directly to an optional
`FileInfo`. The compact index stores one `Row` per path instead. A row groups
devices that share a revision, recording each device's sequence number beside
it.

`expand` turns a compact index back into the reference representation. The
proofs below show that changes have the same effect through either
representation and that applying changes preserves row validity.
-/

namespace Syncomatic

/-- A compact index has one grouped row per path. -/
abbrev CompactIndex (R : Type) [DecidableEq R] :=
  Path → Row R

namespace CompactIndex

variable {R : Type} [DecidableEq R]

/-- The empty compact index has an empty row at every path. -/
def empty : CompactIndex R := fun _ => Row.empty

/-- Recover the per-device reference view by reading each path's row. -/
def expand (s : CompactIndex R) : ReferenceIndex R := fun path device => Row.lookup (s path) device

/-- Apply a change to the row for its path, leaving other paths alone. -/
def apply (s : CompactIndex R) (c : Change R) : CompactIndex R := fun path =>
  if path = c.path then Row.update (s path) c.device c.value else s path

/-- Replay changes from left to right. -/
def replay (s : CompactIndex R) (cs : List (Change R)) : CompactIndex R :=
  cs.foldl apply s

/-- Every path in a valid compact index has a valid row. -/
def Valid (s : CompactIndex R) : Prop :=
  ∀ path, Row.Valid (s path)

theorem empty_valid : Valid (empty : CompactIndex R) := by
  intro path
  exact Row.empty_valid

theorem expand_empty : expand (empty : CompactIndex R) = ReferenceIndex.empty := by
  funext path device
  unfold expand empty ReferenceIndex.empty
  exact Row.lookup_empty device

/-- One compact update expands to the same reference-index update. -/
theorem expand_apply (s : CompactIndex R) (c : Change R) (h : Valid s) :
    expand (apply s c) = ReferenceIndex.apply (expand s) c := by
  funext path device
  unfold expand apply ReferenceIndex.apply
  by_cases hp : path = c.path
  · subst path
    rw [ite_eq_left rfl, Row.lookup_update (s c.path) c.device c.value device (h c.path)]
    by_cases hd : device = c.device
    · subst device
      simp
    · simp [hd]
  · simp [hp]

theorem apply_valid (s : CompactIndex R) (c : Change R) (h : Valid s) : Valid (apply s c) := by
  intro path
  unfold apply
  by_cases hp : path = c.path
  · rw [ite_eq_left hp]
    exact Row.update_valid (s path) c.device c.value (h path)
  · rw [ite_eq_right hp]
    exact h path

theorem replay_valid (s : CompactIndex R) (cs : List (Change R)) (h : Valid s) :
    Valid (replay s cs) := by
  induction cs generalizing s with
  | nil => exact h
  | cons c cs ih => exact ih (apply s c) (apply_valid s c h)

/-- Replaying any list of changes expands to the reference replay. -/
theorem expand_replay (s : CompactIndex R) (cs : List (Change R)) (h : Valid s) :
    expand (replay s cs) = ReferenceIndex.replay (expand s) cs := by
  induction cs generalizing s with
  | nil => rfl
  | cons c cs
    ih =>
    change expand (replay (apply s c) cs) = ReferenceIndex.replay (expand s) (c :: cs)
    rw [ih (apply s c) (apply_valid s c h), expand_apply s c h]
    rfl

/-- Replaying from empty matches replaying the reference index from empty. -/
theorem expand_replay_empty (cs : List (Change R)) :
    expand (replay (empty : CompactIndex R) cs) =
      ReferenceIndex.replay ReferenceIndex.empty cs := by
  rw [expand_replay (empty : CompactIndex R) cs empty_valid, expand_empty]

theorem replay_empty_valid (cs : List (Change R)) : Valid (replay (empty : CompactIndex R) cs) :=
  replay_valid empty cs empty_valid

end CompactIndex

/-!
## Executable examples

`ExampleRevision` is deliberately small: a revision can name a live version or
a tombstone. A tombstone is still a present `FileInfo`; absence is `none`.
-/

inductive ExampleRevision where
  | present (generation : Nat)
  | tombstone (generation : Nat)
  deriving DecidableEq, Repr

namespace CompactIndexExample

open Syncomatic

def file (revision : ExampleRevision) (sequence : Nat) : FileInfo ExampleRevision :=
  { revision := revision, sequence := sequence }

-- Two devices agree on the revision but have different local sequences.
def sameRevision : Row ExampleRevision :=
  Row.update (Row.update Row.empty 1 (file (.present 1) 1)) 2 (file (.present 1) 2)

#guard Row.groupCount sameRevision == 1

#guard Row.lookup sameRevision 1 == some (file (.present 1) 1)

#guard Row.lookup sameRevision 2 == some (file (.present 1) 2)

-- Editing one device splits the row into two groups.
def diverged : Row ExampleRevision :=
  Row.update sameRevision 2 (file (.present 2) 3)

#guard Row.groupCount diverged == 2

#guard Row.lookup diverged 1 == some (file (.present 1) 1)

#guard Row.lookup diverged 2 == some (file (.present 2) 3)

-- Once both devices reach the newer revision, the old group disappears.
def reconverged : Row ExampleRevision :=
  Row.update diverged 1 (file (.present 2) 4)

#guard Row.groupCount reconverged == 1

#guard Row.lookup reconverged 1 == some (file (.present 2) 4)

#guard Row.lookup reconverged 2 == some (file (.present 2) 3)

-- A tombstone is stored as a value; removing the device leaves no entry.
def withTombstone : CompactIndex ExampleRevision :=
  CompactIndex.apply
    (CompactIndex.apply CompactIndex.empty
      { path := "a", device := 1, value := some (file (.present 1) 1) })
    { path := "a", device := 2, value := some (file (.tombstone 1) 2) }

#guard Row.groupCount (withTombstone "a") == 2

#guard CompactIndex.expand withTombstone "a" 2 == some (file (.tombstone 1) 2)

def withoutDeviceTwo : CompactIndex ExampleRevision :=
  CompactIndex.apply withTombstone { path := "a", device := 2, value := none }

#guard Row.groupCount (withoutDeviceTwo "a") == 1

#guard CompactIndex.expand withoutDeviceTwo "a" 2 == none

#guard CompactIndex.expand withTombstone "a" 2 != none

end CompactIndexExample

end Syncomatic
