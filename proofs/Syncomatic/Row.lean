import Syncomatic.ReferenceIndex

/-!
# Grouped row

A row stores the devices for one path. Devices with exactly the same revision
share a group; a group stores only device/sequence pairs, rather than repeating
the revision in a `FileInfo` for every device.
-/

namespace Syncomatic

namespace Row

/-- One revision and its nonempty (in a valid row) device/sequence pairs. -/
structure Group (R : Type) where
  revision : R
  entries : List (DeviceId × Nat)

end Row

/-- The finite list of revision groups for one path. -/
abbrev Row (R : Type) :=
  List (Row.Group R)

namespace Row

namespace Group

/-- Sequence lookup in a device/sequence association list. -/
def lookupEntries : List (DeviceId × Nat) → DeviceId → Option Nat
  | [], _ => none
  | (device, sequence) :: entries, d =>
    if d = device then some sequence else lookupEntries entries d

/-- Sequence lookup within one revision group. -/
def lookup (g : Group R) (d : DeviceId) : Option Nat :=
  lookupEntries g.entries d

/-- The devices stored in a group. -/
def devices (g : Group R) : List DeviceId :=
  g.entries.map Prod.fst

/-- A group is nonempty and contains each device at most once. -/
def Valid (g : Group R) : Prop :=
  g.entries ≠ [] ∧ g.devices.Nodup

/-- Remove a device, leaving pruning of an empty group to the row. -/
def detach (d : DeviceId) (g : Group R) : Group R :=
  { g with entries := g.entries.filter (fun entry => decide (entry.1 ≠ d)) }

/-- Remove a device and prune the group if it becomes empty. -/
def detach? (d : DeviceId) (g : Group R) : Option (Group R) :=
  let detached := g.detach d
  if detached.entries = [] then none else some detached

/-- Add a device to a group already known to have the requested revision. -/
def join [DecidableEq R] (d : DeviceId) (v : FileInfo R) (g : Group R) : Group R :=
  if g.revision = v.revision then { g with entries := (d, v.sequence) :: g.entries } else g

@[simp]
theorem join_revision [DecidableEq R] (g : Group R) (d : DeviceId) (v : FileInfo R) :
    (g.join d v).revision = g.revision := by
  by_cases hrevision : g.revision = v.revision <;> simp [join, hrevision]

theorem join_lookup [DecidableEq R] (g : Group R) (d : DeviceId) (v : FileInfo R) (q : DeviceId) :
    (g.join d v).lookup q =
      if g.revision = v.revision then (if q = d then some v.sequence else g.lookup q)
      else g.lookup q := by
  by_cases hrevision : g.revision = v.revision <;> by_cases hqd : q = d <;>
    simp [join, lookup, lookupEntries, hrevision, hqd]

@[simp]
theorem lookup_empty (d : DeviceId) : lookup { revision := r, entries := [] } d = none := by rfl

theorem lookupEntries_filter (entries : List (DeviceId × Nat)) (d q : DeviceId) :
    lookupEntries (entries.filter (fun entry => decide (entry.1 ≠ d))) q =
      if q = d then none else lookupEntries entries q := by
  induction entries with
  | nil => simp [lookupEntries]
  | cons entry entries ih =>
    rcases entry with ⟨device, sequence⟩
    by_cases hddevice : device = d
    · rw [List.filter_cons_of_neg (by simp [hddevice])]
      by_cases hqd : q = d
      · subst q
        simpa using ih
      · have hqdevice : q ≠ device := fun h => hqd (h.trans hddevice)
        simpa [lookupEntries, hqd, hqdevice] using ih
    · rw [List.filter_cons_of_pos (by simp [hddevice])]
      by_cases hqd : q = d
      · subst q
        have hdevice : d ≠ device := fun h => hddevice h.symm
        simpa [lookupEntries, hdevice] using ih
      · by_cases hqdevice : q = device
        · subst q
          simp [lookupEntries, hqd]
        · simpa [lookupEntries, hqd, hqdevice] using ih

theorem lookup_detach (g : Group R) (d q : DeviceId) :
    (g.detach d).lookup q = if q = d then none else g.lookup q := by
  exact lookupEntries_filter g.entries d q

theorem lookupEntries_eq_none_iff (entries : List (DeviceId × Nat)) (d : DeviceId) :
    lookupEntries entries d = none ↔ d ∉ entries.map Prod.fst := by
  induction entries with
  | nil => simp [lookupEntries]
  | cons entry entries ih =>
    rcases entry with ⟨device, sequence⟩
    by_cases h : d = device <;> simp [lookupEntries, h, ih] at *

theorem lookup_eq_none_iff (g : Group R) (d : DeviceId) : g.lookup d = none ↔ d ∉ g.devices := by
  exact lookupEntries_eq_none_iff g.entries d

theorem detach?_eq_some {d : DeviceId} {g detached : Group R} (h : g.detach? d = some detached) :
    detached = g.detach d ∧ detached.entries ≠ [] := by
  unfold detach? at h
  dsimp only at h
  split at h
  · contradiction
  · next hnonempty =>
      cases h
      exact ⟨rfl, hnonempty⟩

theorem valid_detach {g detached : Group R} {d : DeviceId} (h : g.Valid)
    (hdetached : g.detach? d = some detached) : detached.Valid := by
  rcases detach?_eq_some hdetached with ⟨rfl, hnonempty⟩
  refine ⟨hnonempty, ?_⟩
  apply List.pairwise_map.mpr
  exact (List.pairwise_map.mp h.2).filter _

theorem valid_join [DecidableEq R] {g : Group R} {d : DeviceId} {v : FileInfo R} (h : g.Valid)
    (hd : g.lookup d = none) : (g.join d v).Valid := by
  by_cases hrevision : g.revision = v.revision
  · refine ⟨?_, ?_⟩
    · simp [join, hrevision]
    · have hnotmem : d ∉ g.devices := (lookup_eq_none_iff g d).mp hd
      simpa [join, devices, hrevision] using
        (List.nodup_cons.mpr ⟨hnotmem, h.2⟩ : (d :: g.devices).Nodup)
  · simpa [join, hrevision] using h

end Group

/-- Two groups have different revisions and no device in common. -/
def Compatible (g h : Group R) : Prop :=
  g.revision ≠ h.revision ∧ ∀ d, g.lookup d = none ∨ h.lookup d = none

/-- Valid rows have unique revisions, nonempty groups, and globally unique
devices. `Pairwise` checks every pair of distinct groups; `Group.Valid` checks
uniqueness within each group. -/
def Valid (s : Row R) : Prop :=
  s.Pairwise Compatible ∧ ∀ g ∈ s, g.Valid

/-- The empty row. -/
def empty : Row R :=
  []

/-- Number of revision groups currently stored. -/
def groupCount (s : Row R) : Nat :=
  s.length

/-- Find a device and reconstruct its revision from its containing group. -/
def lookup (s : Row R) (d : DeviceId) : Option (FileInfo R) :=
  match s with
  | [] => none
  | g :: groups =>
    match g.lookup d with
    | some sequence => some { revision := g.revision, sequence := sequence }
    | none => lookup groups d

/-- Detach a device from every group and prune groups left empty. -/
def detach (d : DeviceId) (s : Row R) : Row R :=
  s.filterMap (fun g => g.detach? d)

/-- Join the group with the requested revision, or create that group. -/
def join [DecidableEq R] (d : DeviceId) (v : FileInfo R) : Row R → Row R
  | [] => [{ revision := v.revision, entries := [(d, v.sequence)] }]
  | g :: groups => if g.revision = v.revision then g.join d v :: groups else g :: join d v groups

/-- Replace one device's value. Absence detaches the device; a present value is
joined to its exact-revision group after detaching the old value. -/
def update [DecidableEq R] (s : Row R) (d : DeviceId) (v : Option (FileInfo R)) : Row R :=
  match v with
  | none => detach d s
  | some info => join d info (detach d s)

theorem lookup_cons_eq_none {g : Group R} {groups : Row R} {d : DeviceId} :
    lookup (g :: groups) d = none ↔ g.lookup d = none ∧ lookup groups d = none := by
  cases hg : g.lookup d <;> simp [lookup, hg]

theorem lookup_group_eq_none {groups : Row R} {g : Group R} {d : DeviceId} (hg : g ∈ groups)
    (h : lookup groups d = none) : g.lookup d = none := by
  induction groups with
  | nil => contradiction
  | cons head tail ih =>
    rw [lookup_cons_eq_none] at h
    rcases List.mem_cons.mp hg with rfl | htail
    · exact h.1
    · exact ih htail h.2

theorem detach_cons (d : DeviceId) (g : Group R) (groups : Row R) :
    detach d (g :: groups) =
      match g.detach? d with
      | none => detach d groups
      | some detached => detached :: detach d groups := by
  unfold detach
  rw [List.filterMap_cons]
  cases g.detach? d <;> rfl

theorem lookup_detach (s : Row R) (d q : DeviceId) :
    lookup (detach d s) q = if q = d then none else lookup s q := by
  induction s with
  | nil => simp [detach, lookup]
  | cons g groups ih =>
    by_cases hdetached : (g.detach d).entries = []
    · have hoption : g.detach? d = none := by simp [Group.detach?, hdetached]
      have hg : (g.detach d).lookup q = none := by
        simp [Group.lookup, Group.lookupEntries, hdetached]
      rw [Group.lookup_detach] at hg
      rw [detach_cons, hoption]
      by_cases hqd : q = d
      · simpa [hqd] using ih
      · have hglookup : g.lookup q = none := by simpa [hqd] using hg
        simp [lookup, ih, hqd, hglookup]
    · have hoption : g.detach? d = some (g.detach d) := by simp [Group.detach?, hdetached]
      rw [detach_cons, hoption]
      by_cases hqd : q = d
      · subst q
        simp only [lookup]
        rw [Group.lookup_detach]
        simpa using ih
      · simp only [lookup]
        rw [Group.lookup_detach]
        simp [hqd, Group.detach, ih]

theorem compatible_detach {a b a' b' : Group R} {d : DeviceId} (h : Compatible a b)
    (ha : a.detach? d = some a') (hb : b.detach? d = some b') : Compatible a' b' := by
  rcases Group.detach?_eq_some ha with ⟨rfl, _⟩
  rcases Group.detach?_eq_some hb with ⟨rfl, _⟩
  refine ⟨h.1, ?_⟩
  intro q
  rw [Group.lookup_detach, Group.lookup_detach]
  by_cases hqd : q = d
  · simp [hqd]
  · simpa [hqd] using h.2 q

theorem detach_valid (s : Row R) (d : DeviceId) (h : Valid s) : Valid (detach d s) := by
  constructor
  · refine List.Pairwise.filterMap (fun g : Group R => g.detach? d) ?_ h.1
    intro a b hab a' ha b' hb
    exact compatible_detach hab ha hb
  · intro detached hdetached
    rcases List.mem_filterMap.mp hdetached with ⟨g, hg, hoption⟩
    exact Group.valid_detach (h.2 g hg) hoption

namespace Compatible

theorem join_left [DecidableEq R] {a b : Group R} {d : DeviceId} {v : FileInfo R}
    (h : Compatible a b) (hb : b.lookup d = none) : Compatible (a.join d v) b := by
  refine ⟨by simpa using h.1, ?_⟩
  intro q
  by_cases hrevision : a.revision = v.revision
  · by_cases hqd : q = d
    · subst q
      simp [Group.join_lookup, hrevision, hb]
    · simpa [Group.join_lookup, hrevision, hqd] using h.2 q
  · simpa [Group.join_lookup, hrevision] using h.2 q

theorem join_right [DecidableEq R] {a b : Group R} {d : DeviceId} {v : FileInfo R}
    (h : Compatible a b) (ha : a.lookup d = none) : Compatible a (b.join d v) := by
  refine ⟨by simpa using h.1, ?_⟩
  intro q
  by_cases hrevision : b.revision = v.revision
  · by_cases hqd : q = d
    · subst q
      simp [Group.join_lookup, hrevision, ha]
    · simpa [Group.join_lookup, hrevision, hqd] using h.2 q
  · simpa [Group.join_lookup, hrevision] using h.2 q

end Compatible

theorem compatible_join_tail [DecidableEq R] (g : Group R) (groups : Row R) (d : DeviceId)
    (v : FileInfo R) (hrevision : g.revision ≠ v.revision) (hg : g.lookup d = none)
    (hcompatible : ∀ b ∈ groups, Compatible g b) (hnone : lookup groups d = none) :
    ∀ b ∈ join d v groups, Compatible g b := by
  induction groups with
  | nil =>
    intro b hb
    have hb' : b = { revision := v.revision, entries := [(d, v.sequence)] } := by
      simpa [join] using hb
    subst b
    refine ⟨hrevision, ?_⟩
    intro q
    by_cases hqd : q = d
    · subst q
      exact Or.inl hg
    · right
      simp [Group.lookup, Group.lookupEntries, hqd]
  | cons a groups ih =>
    rw [lookup_cons_eq_none] at hnone
    have hcompatibleTail : ∀ b ∈ groups, Compatible g b := by
      intro b hb
      exact hcompatible b (List.mem_cons_of_mem a hb)
    by_cases harevision : a.revision = v.revision
    · intro b hb
      rw [join, ite_eq_left harevision] at hb
      rcases List.mem_cons.mp hb with rfl | hb
      · exact (hcompatible _ List.mem_cons_self).join_right hg
      · exact hcompatible b (List.mem_cons_of_mem _ hb)
    · intro b hb
      rw [join, ite_eq_right harevision] at hb
      rcases List.mem_cons.mp hb with rfl | hb
      · exact hcompatible _ List.mem_cons_self
      · exact ih hcompatibleTail hnone.2 b hb

theorem join_valid [DecidableEq R] (s : Row R) (d : DeviceId) (v : FileInfo R) (h : Valid s)
    (hnone : lookup s d = none) : Valid (join d v s) := by
  induction s with
  | nil =>
    constructor
    · simp [join, Compatible]
    · intro g hg
      have hg' : g = { revision := v.revision, entries := [(d, v.sequence)] } := by
        simpa [join] using hg
      subst g
      exact ⟨by simp, by simp [Group.devices]⟩
  | cons g groups ih =>
    rw [lookup_cons_eq_none] at hnone
    have hgvalid : g.Valid := h.2 g (by simp)
    have htail : Valid groups := by
      refine ⟨(List.pairwise_cons.mp h.1).2, ?_⟩
      intro b hb
      exact h.2 b (List.mem_cons_of_mem g hb)
    by_cases hrevision : g.revision = v.revision
    · rw [join, ite_eq_left hrevision]
      constructor
      · apply List.pairwise_cons.mpr
        constructor
        · intro b hb
          exact ((List.pairwise_cons.mp h.1).1 b hb).join_left (lookup_group_eq_none hb hnone.2)
        · exact (List.pairwise_cons.mp h.1).2
      · intro b hb
        rcases List.mem_cons.mp hb with rfl | hb
        · exact Group.valid_join hgvalid hnone.1
        · exact h.2 b (List.mem_cons_of_mem g hb)
    · rw [join, ite_eq_right hrevision]
      have hjoinedTail : Valid (join d v groups) := ih htail hnone.2
      constructor
      · apply List.pairwise_cons.mpr
        constructor
        · exact
            compatible_join_tail g groups d v hrevision hnone.1 (List.pairwise_cons.mp h.1).1
              hnone.2
        · exact hjoinedTail.1
      · intro b hb
        rcases List.mem_cons.mp hb with rfl | hb
        · exact hgvalid
        · exact hjoinedTail.2 b hb

theorem lookup_join [DecidableEq R] (s : Row R) (d : DeviceId) (v : FileInfo R) (q : DeviceId)
    (hnone : lookup s d = none) : lookup (join d v s) q = if q = d then some v else lookup s q := by
  induction s with
  | nil => by_cases hqd : q = d <;> simp [join, lookup, Group.lookup, Group.lookupEntries, hqd]
  | cons g groups ih =>
    rw [lookup_cons_eq_none] at hnone
    by_cases hrevision : g.revision = v.revision
    · by_cases hqd : q = d
      · subst q
        simp [join, lookup, Group.join, Group.lookup, Group.lookupEntries, hrevision]
      · simp [join, lookup, Group.join, Group.lookup, Group.lookupEntries, hrevision, hqd]
    · by_cases hqd : q = d
      · subst q
        simp [join, lookup, hrevision, hnone.1, ih hnone.2]
      · simp [join, lookup, hrevision, hqd, ih hnone.2]

@[simp]
theorem lookup_empty (d : DeviceId) : lookup (empty : Row R) d = none := by rfl

theorem empty_valid : Valid (empty : Row R) := by exact ⟨by simp [empty], by simp [empty]⟩

theorem update_valid [DecidableEq R] (s : Row R) (d : DeviceId) (v : Option (FileInfo R))
    (h : Valid s) : Valid (update s d v) := by
  cases v with
  | none => exact detach_valid s d h
  | some info =>
    apply join_valid
    · exact detach_valid s d h
    · rw [lookup_detach]
      simp

theorem lookup_update_unconditional [DecidableEq R] (s : Row R) (d : DeviceId)
    (v : Option (FileInfo R)) (q : DeviceId) :
    lookup (update s d v) q = if q = d then v else lookup s q := by
  cases v with
  | none => exact lookup_detach s d q
  | some info =>
    rw [update, lookup_join]
    · by_cases hqd : q = d
      · simp [hqd]
      · simp [hqd, lookup_detach]
    · rw [lookup_detach]
      simp

/-- The requested validity-carrying interface; the stronger equation above
also holds for malformed input rows. -/
theorem lookup_update [DecidableEq R] (s : Row R) (d : DeviceId) (v : Option (FileInfo R))
    (q : DeviceId) (_h : Valid s) : lookup (update s d v) q = if q = d then v else lookup s q := by
  exact lookup_update_unconditional s d v q

end Row

end Syncomatic
