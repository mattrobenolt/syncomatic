import Syncomatic.Checkpoint

/-!
# Sparse overlay

An overlay holds the last update for each `(path, device)` pair without
rewriting the base index. A missing overlay entry is `inherit`: the read falls
through to the base. The three overlay cases are distinct:

* `inherit`: keep the base entry;
* `removed`: hide the base entry, making the pair absent;
* `present info`: override the base with `info`. A tombstone revision is a
  `FileInfo`, so it is `present`, not `removed`.

Folding changes into an overlay and consulting that overlay over an arbitrary
base equals reference replay. The result is preserved for arbitrary suffixes
whether the overlay is rebased into the combined state or checkpointed as a
valid snapshot.
-/

namespace Syncomatic

/-- One sparse overlay entry. -/
inductive OverlayValue (R : Type) where
  /-- No overlay entry: consult the base. -/
  | inherit
  /-- Override the base with absence. -/
  | removed
  /-- Override the base with a present value, including a tombstone. -/
  | present (info : FileInfo R)
  deriving DecidableEq, Repr

/-- A sparse overlay maps each `(path, device)` pair to its last update. -/
abbrev Overlay (R : Type) :=
  Path → DeviceId → OverlayValue R

namespace Overlay

section Basic

variable {R : Type}

/-- The empty overlay inherits every pair from the base. -/
def empty : Overlay R := fun _ _ => .inherit

/-- Convert a change value to an overlay entry. Absence is a removal; a
present value, including a tombstone revision, stays present. -/
def ofValue (value : Option (FileInfo R)) : OverlayValue R :=
  match value with
  | none => .removed
  | some info => .present info

/-- Record the last update for a change's `(path, device)` key. -/
def record (o : Overlay R) (c : Change R) : Overlay R := fun path device =>
  if path = c.path ∧ device = c.device then ofValue c.value else o path device

/-- Fold changes from left to right into an overlay. Later updates for the same
key replace earlier ones. -/
def ofChanges (cs : List (Change R)) : Overlay R :=
  cs.foldl record empty

/-- Consult an overlay over an arbitrary base reference view. -/
def consult (base : ReferenceIndex R) (o : Overlay R) : ReferenceIndex R := fun path device =>
  match o path device with
  | .inherit => base path device
  | .removed => none
  | .present info => some info

/-- Materialize an overlay into a combined reference view. -/
def rebase (base : ReferenceIndex R) (o : Overlay R) : ReferenceIndex R :=
  consult base o

@[simp]
theorem ofValue_none : ofValue (R := R) none = .removed :=
  rfl

@[simp]
theorem ofValue_some (info : FileInfo R) : ofValue (some info) = .present info :=
  rfl

@[simp]
theorem consult_empty (base : ReferenceIndex R) : consult base empty = base := by
  funext path device
  rfl

theorem consult_inherit (base : ReferenceIndex R) (o : Overlay R) (path : Path) (device : DeviceId)
    (h : o path device = .inherit) : consult base o path device = base path device := by
  simp [consult, h]

theorem consult_removed (base : ReferenceIndex R) (o : Overlay R) (path : Path) (device : DeviceId)
    (h : o path device = .removed) : consult base o path device = none := by simp [consult, h]

theorem consult_present (base : ReferenceIndex R) (o : Overlay R) (path : Path) (device : DeviceId)
    (info : FileInfo R) (h : o path device = .present info) :
    consult base o path device = some info := by simp [consult, h]

@[simp]
theorem record_own (o : Overlay R) (c : Change R) :
    record o c c.path c.device = ofValue c.value := by simp [record]

theorem record_other (o : Overlay R) (c : Change R) (path : Path) (device : DeviceId)
    (h : ¬(path = c.path ∧ device = c.device)) : record o c path device = o path device := by
  simp [record, h]

/-- A later record for the same key replaces the earlier record. -/
theorem record_overwrite (o : Overlay R) (c₁ c₂ : Change R) (hpath : c₁.path = c₂.path)
    (hdevice : c₁.device = c₂.device) : record (record o c₁) c₂ = record o c₂ := by
  funext path device
  by_cases h : path = c₂.path ∧ device = c₂.device
  · rcases h with ⟨rfl, rfl⟩
    simp [record]
  · have h₁ : ¬(path = c₁.path ∧ device = c₁.device) := by
      intro hc
      exact h ⟨hc.1.trans hpath, hc.2.trans hdevice⟩
    simp [record, h, h₁]

/-- Recording one change into an overlay commutes with applying that change to
the consulted reference view. -/
theorem consult_record (base : ReferenceIndex R) (o : Overlay R) (c : Change R) :
    consult base (record o c) = ReferenceIndex.apply (consult base o) c := by
  funext path device
  by_cases h : path = c.path ∧ device = c.device
  · rcases h with ⟨rfl, rfl⟩
    unfold consult record ReferenceIndex.apply ofValue
    cases c.value <;> simp
  · rw [ReferenceIndex.apply_other_not_match (consult base o) c path device h]
    simp [consult, record, h]

/-- Folding changes into any initial overlay and consulting over any base
matches replaying those changes on the consulted initial view. -/
theorem consult_foldl (base : ReferenceIndex R) (o : Overlay R) (cs : List (Change R)) :
    consult base (cs.foldl record o) = ReferenceIndex.replay (consult base o) cs := by
  induction cs generalizing o with
  | nil => rfl
  | cons c cs ih =>
    rw [List.foldl_cons, ih (record o c), consult_record]
    rfl

/-- Folding changes into the empty overlay and consulting over an arbitrary
base equals reference replay from that base. -/
theorem consult_ofChanges (base : ReferenceIndex R) (cs : List (Change R)) :
    consult base (ofChanges cs) = ReferenceIndex.replay base cs := by
  unfold ofChanges
  rw [consult_foldl, consult_empty]

theorem rebase_ofChanges (base : ReferenceIndex R) (cs : List (Change R)) :
    rebase base (ofChanges cs) = ReferenceIndex.replay base cs :=
  consult_ofChanges base cs

/-- Folding a suffix into the existing overlay is the same as replaying the
suffix on the combined state. This is the checkpoint-overlay extension step. -/
theorem consult_suffix (base : ReferenceIndex R) (o : Overlay R) (suffix : List (Change R)) :
    consult base (suffix.foldl record o) = ReferenceIndex.replay (consult base o) suffix :=
  consult_foldl base o suffix

theorem ofChanges_append (before after : List (Change R)) :
    ofChanges (before ++ after) = after.foldl record (ofChanges before) := by
  unfold ofChanges
  rw [List.foldl_append]

/-- Extending an overlay with a suffix and consulting it equals consulting the
folded prefix and replaying the suffix on the combined state. -/
theorem consult_ofChanges_append (base : ReferenceIndex R) (before after : List (Change R)) :
    consult base (ofChanges (before ++ after)) =
      ReferenceIndex.replay (consult base (ofChanges before)) after := by
  rw [ofChanges_append, consult_foldl, consult_ofChanges]

/-- After rebasing the prefix overlay into the combined state, replaying an
arbitrary suffix equals reference replay of the whole change list. -/
theorem rebase_suffix (base : ReferenceIndex R) (before suffix : List (Change R)) :
    ReferenceIndex.replay (rebase base (ofChanges before)) suffix =
      ReferenceIndex.replay base (before ++ suffix) := by
  rw [rebase, ← consult_ofChanges_append, consult_ofChanges]

end Basic

section Compact

variable {R : Type} [DecidableEq R]

/-- Expanded compact replay of changes equals consulting the folded overlay. -/
theorem expand_replay (base : CompactIndex R) (cs : List (Change R))
    (hvalid : CompactIndex.Valid base) :
    CompactIndex.expand (CompactIndex.replay base cs) =
      consult (CompactIndex.expand base) (ofChanges cs) := by
  rw [CompactIndex.expand_replay base cs hvalid, consult_ofChanges]

/-- Checkpoint a valid compact base combined with a folded overlay. -/
def checkpoint (base : CompactIndex R) (cs : List (Change R)) (hvalid : CompactIndex.Valid base) :
    Checkpoint.Snapshot R :=
  { state := CompactIndex.replay base cs
    valid := CompactIndex.replay_valid base cs hvalid }

/-- The checkpoint's expanded view equals the rebased combined view. -/
theorem checkpoint_expand (base : CompactIndex R) (cs : List (Change R))
    (hvalid : CompactIndex.Valid base) :
    (checkpoint base cs hvalid).expand = rebase (CompactIndex.expand base) (ofChanges cs) := by
  unfold Checkpoint.Snapshot.expand checkpoint rebase
  exact expand_replay base cs hvalid

/-- Replaying any flat suffix as a one-batch history on the checkpoint yields
the same expanded reference view as replaying the suffix on the rebased
combined state, and the checkpoint remains valid. -/
theorem checkpoint_suffix (base : CompactIndex R) (before suffix : List (Change R))
    (hvalid : CompactIndex.Valid base) :
    CompactIndex.expand ((checkpoint base before hvalid).recover [suffix]) =
        ReferenceIndex.replay (rebase (CompactIndex.expand base) (ofChanges before)) suffix ∧
      CompactIndex.Valid ((checkpoint base before hvalid).recover [suffix]) := by
  have hsnapshot :
    (checkpoint base before hvalid).expand = rebase (CompactIndex.expand base) (ofChanges before) :=
    checkpoint_expand base before hvalid
  have hflat : ([suffix] : Transaction.History R).flatten = suffix := by simp
  constructor
  · rw [Checkpoint.Snapshot.expand_recover, hflat, hsnapshot]
  · exact Checkpoint.Snapshot.recover_valid _ [suffix]

/-- Rebasing a compact base through the folded overlay and then replaying any
suffix expands to reference replay of the whole change list. -/
theorem compact_rebase_suffix (base : CompactIndex R) (before suffix : List (Change R))
    (hvalid : CompactIndex.Valid base) :
    CompactIndex.expand (CompactIndex.replay (CompactIndex.replay base before) suffix) =
      ReferenceIndex.replay (CompactIndex.expand base) (before ++ suffix) := by
  have hrebase :
    ReferenceIndex.replay (CompactIndex.expand base) before =
      rebase (CompactIndex.expand base) (ofChanges before) :=
    (rebase_ofChanges (CompactIndex.expand base) before).symm
  rw [CompactIndex.expand_replay (CompactIndex.replay base before) suffix
      (CompactIndex.replay_valid base before hvalid),
    CompactIndex.expand_replay base before hvalid, hrebase, rebase_suffix]

/-- A checkpoint of the overlay stays observationally equal to reference
replay of the complete change list under every suffix, and remains valid. -/
theorem checkpoint_suffix_replay (base : CompactIndex R) (before suffix : List (Change R))
    (hvalid : CompactIndex.Valid base) :
    CompactIndex.expand ((checkpoint base before hvalid).recover [suffix]) =
        ReferenceIndex.replay (CompactIndex.expand base) (before ++ suffix) ∧
      CompactIndex.Valid ((checkpoint base before hvalid).recover [suffix]) := by
  rcases checkpoint_suffix base before suffix hvalid with ⟨hexpand, hvalid'⟩
  refine ⟨?_, hvalid'⟩
  rw [hexpand, rebase_suffix]

end Compact

end Overlay

end Syncomatic
