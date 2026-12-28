import Syncomatic.VersionVector

namespace Syncomatic

abbrev Path :=
  String

structure FileInfo (R : Type) where
  /-- Exact revision, including tombstone revisions. -/
  revision : R
  /-- Index sequence for this entry. -/
  sequence : Nat
  deriving DecidableEq, Repr

/-- Maps each path and device to its file info. `none` means the entry is
absent, not a deletion marker; tombstones are `FileInfo` values whose
`revision` is the tombstone value. -/
abbrev ReferenceIndex (R : Type) :=
  Path → DeviceId → Option (FileInfo R)

structure Change (R : Type) where
  path : Path
  device : DeviceId
  /-- Replacement value; `none` makes the entry absent. -/
  value : Option (FileInfo R)
  deriving Repr

namespace ReferenceIndex

def empty : ReferenceIndex R := fun _ _ => none

def apply (s : ReferenceIndex R) (c : Change R) : ReferenceIndex R := fun path device =>
  if path = c.path ∧ device = c.device then c.value else s path device

def replay (s : ReferenceIndex R) (cs : List (Change R)) : ReferenceIndex R :=
  cs.foldl apply s

theorem apply_own {R : Type} (s : ReferenceIndex R) (c : Change R) :
    apply s c c.path c.device = c.value := by
  unfold apply
  exact ite_eq_left (And.intro rfl rfl)

theorem apply_other_not_match {R : Type} (s : ReferenceIndex R) (c : Change R) (path : Path)
    (device : DeviceId) (h : ¬(path = c.path ∧ device = c.device)) :
    apply s c path device = s path device := by
  unfold apply
  exact ite_eq_right h

theorem apply_other_path {R : Type} (s : ReferenceIndex R) (c : Change R) (path : Path)
    (device : DeviceId) (h : path ≠ c.path) : apply s c path device = s path device := by
  exact apply_other_not_match s c path device (fun hmatch => h hmatch.1)

theorem apply_other_device {R : Type} (s : ReferenceIndex R) (c : Change R) (path : Path)
    (device : DeviceId) (h : device ≠ c.device) : apply s c path device = s path device := by
  exact apply_other_not_match s c path device (fun hmatch => h hmatch.2)

theorem apply_other {R : Type} (s : ReferenceIndex R) (c : Change R) (path : Path)
    (device : DeviceId) (h : path ≠ c.path ∨ device ≠ c.device) :
    apply s c path device = s path device := by
  rcases h with hpath | hdevice
  · exact apply_other_path s c path device hpath
  · exact apply_other_device s c path device hdevice

theorem last_write_wins {R : Type} (s : ReferenceIndex R) (c₁ c₂ : Change R)
    (hpath : c₁.path = c₂.path) (hdevice : c₁.device = c₂.device) :
    apply (apply s c₁) c₂ c₁.path c₁.device = c₂.value := by
  rw [hpath, hdevice]
  exact apply_own (apply s c₁) c₂

theorem independent_changes_commute {R : Type} (s : ReferenceIndex R) (c₁ c₂ : Change R)
    (h : c₁.path ≠ c₂.path ∨ c₁.device ≠ c₂.device) :
    apply (apply s c₁) c₂ = apply (apply s c₂) c₁ := by
  funext path device
  by_cases h₁ : path = c₁.path ∧ device = c₁.device
  · have h₂ : ¬(path = c₂.path ∧ device = c₂.device) := by
      intro h₂
      rcases h with hpath | hdevice
      · exact hpath (h₁.1.symm.trans h₂.1)
      · exact hdevice (h₁.2.symm.trans h₂.2)
    have hl : apply (apply s c₁) c₂ path device = c₁.value := by
      rw [apply_other_not_match (apply s c₁) c₂ path device h₂, h₁.1, h₁.2]
      exact apply_own s c₁
    have hr : apply (apply s c₂) c₁ path device = c₁.value := by
      rw [h₁.1, h₁.2]
      exact apply_own (apply s c₂) c₁
    exact hl.trans hr.symm
  · by_cases h₂ : path = c₂.path ∧ device = c₂.device
    · have hl : apply (apply s c₁) c₂ path device = c₂.value := by
        rw [h₂.1, h₂.2]
        exact apply_own (apply s c₁) c₂
      have hr : apply (apply s c₂) c₁ path device = c₂.value := by
        rw [apply_other_not_match (apply s c₂) c₁ path device h₁, h₂.1, h₂.2]
        exact apply_own s c₂
      exact hl.trans hr.symm
    · have hl : apply (apply s c₁) c₂ path device = s path device := by
        rw [apply_other_not_match (apply s c₁) c₂ path device h₂]
        exact apply_other_not_match s c₁ path device h₁
      have hr : apply (apply s c₂) c₁ path device = s path device := by
        rw [apply_other_not_match (apply s c₂) c₁ path device h₁]
        exact apply_other_not_match s c₂ path device h₂
      exact hl.trans hr.symm

end ReferenceIndex

end Syncomatic
