import Syncomatic.ReferenceIndex

/-!
# Durable incremental resume

This is a logical model of stock's latest-per-name index exchange. Events from
all devices may be interleaved, but each device's sequence strictly increases.
A cursor records the generation and sequence for every device independently.
Sequence numbers need not be consecutive and paths may occur any number of
times.

`Value.tombstone` is a present value. The outer `none` in a reference index is
only the absence of any row; it is not a deletion. A complete latest-per-name
snapshot therefore contains tombstones for deleted names.

The main theorem starts with the exact replay of a complete prefix through
cursor `k`. Given the complete latest snapshot at cursor `n`, it keeps the base
row unless the latest row has `sequence > k`. The result is the complete current
snapshot. The essential invariant is that no event at or below `k` was forgotten
in the suffix, sequences do not roll back, and all events belong to the cursor's
generation. The batch form restarts from any prefix of complete batches.
-/

namespace Syncomatic

namespace Resume

/-- A stock row is live data or an explicit tombstone. -/
inductive Value (R : Type) where
  | live (revision : R)
  | tombstone (revision : R)
  deriving DecidableEq, Repr

/-- One present index event. `generation` is the device's index ID. -/
structure Event (R : Type) where
  generation : Nat
  device : DeviceId
  sequence : Nat
  path : Path
  value : Value R
  deriving DecidableEq, Repr

/-- Independent durable positions for the devices in an index. -/
structure Cursor where
  generation : DeviceId → Nat
  sequence : DeviceId → Nat

/-- The latest row for each `(path, device)`; `none` means never present. -/
abbrev Snapshot (R : Type) :=
  ReferenceIndex (Value R)

/-- Convert an event to an always-present reference-index change. -/
def Event.toChange (e : Event R) : Change (Value R) :=
  { path := e.path
    device := e.device
    value := some { revision := e.value, sequence := e.sequence } }

/-- Install one latest row. -/
def apply (s : Snapshot R) (e : Event R) : Snapshot R :=
  ReferenceIndex.apply s e.toChange

/-- Replay events from left to right, retaining only the latest row per name. -/
def replay (s : Snapshot R) (events : List (Event R)) : Snapshot R :=
  events.foldl apply s

/-- Every pair of later events for one device has a strictly greater sequence.
There is no consecutive-sequence requirement, so sparse gaps are allowed. -/
def PerDeviceIncreasing (events : List (Event R)) : Prop :=
  events.Pairwise
    (fun earlier later => earlier.device = later.device → earlier.sequence < later.sequence)

/-- All events belong to the generation recorded for their device. -/
def SameGeneration (generation : DeviceId → Nat) (events : List (Event R)) : Prop :=
  ∀ e ∈ events, e.generation = generation e.device

/-- A complete latest-per-name snapshot at `n`: it is exactly replay of all
rows through `n`, in the generations identified by `n`. -/
def CompleteLatestAt (n : Cursor) (events : List (Event R)) (current : Snapshot R) : Prop :=
  current = replay ReferenceIndex.empty events ∧
    SameGeneration n.generation events ∧ ∀ e ∈ events, e.sequence ≤ n.sequence e.device

/-- The durable resume invariant for an exact prefix and a later suffix.

The two sequence bounds say that no row at or below `k` was forgotten. Together
with per-device strict increase they also exclude sequence rollback. Generation
equality prevents comparing cursors from different index IDs. -/
def ValidSplit (k : Cursor) (before after : List (Event R)) : Prop :=
  PerDeviceIncreasing (before ++ after) ∧
    SameGeneration k.generation (before ++ after) ∧
    (∀ e ∈ before, e.sequence ≤ k.sequence e.device) ∧ ∀ e ∈ after, k.sequence e.device < e.sequence

/-- Apply only the complete snapshot's latest rows strictly after `k`. Rows at
or below `k` come from the exact durable base. -/
def resume (k : Cursor) (base current : Snapshot R) : Snapshot R := fun path device =>
  match current path device with
  | some row => if k.sequence device < row.sequence then some row else base path device
  | none => base path device

/-- `base` is exact through `k` relative to `current`: every current row not
after `k` is already in `base`, and `base` has no name forgotten by `current`.
This is the pointwise no-forgotten-rows invariant used by the resume proof. -/
def ExactThrough (k : Cursor) (base current : Snapshot R) : Prop :=
  (∀ path device, current path device = none → base path device = none) ∧
    ∀ path device row,
      current path device = some row →
        row.sequence ≤ k.sequence device → base path device = some row

theorem exactThrough_refl (k : Cursor) (base : Snapshot R) : ExactThrough k base base := by
  constructor
  · intro _ _ h
    exact h
  · intro _ _ _ h _
    exact h

/-- Installing a row strictly after `k` cannot invalidate an exact base. -/
theorem exactThrough_apply_after {k : Cursor} {base current : Snapshot R} (e : Event R)
    (hafter : k.sequence e.device < e.sequence) (hexact : ExactThrough k base current) :
    ExactThrough k base (apply current e) := by
  constructor
  · intro path device hnone
    by_cases hkey : path = e.path ∧ device = e.device
    · rcases hkey with ⟨rfl, rfl⟩
      change
        ReferenceIndex.apply current e.toChange e.toChange.path e.toChange.device = none at hnone
      rw [ReferenceIndex.apply_own] at hnone
      contradiction
    · rw [apply, ReferenceIndex.apply_other_not_match _ _ _ _ hkey] at hnone
      exact hexact.1 path device hnone
  · intro path device row hsome hle
    by_cases hkey : path = e.path ∧ device = e.device
    · rcases hkey with ⟨rfl, rfl⟩
      change
        ReferenceIndex.apply current e.toChange e.toChange.path e.toChange.device =
          some row at hsome
      rw [ReferenceIndex.apply_own] at hsome
      cases hsome
      exact absurd hle (Nat.not_le_of_lt hafter)
    · rw [apply, ReferenceIndex.apply_other_not_match _ _ _ _ hkey] at hsome
      exact hexact.2 path device row hsome hle

/-- Replaying only rows after `k` preserves exactness of the original base. -/
theorem exactThrough_replay_after {k : Cursor} {base current : Snapshot R} (after : List (Event R))
    (hexact : ExactThrough k base current)
    (hafter : ∀ e ∈ after, k.sequence e.device < e.sequence) :
    ExactThrough k base (replay current after) := by
  induction after generalizing current with
  | nil => exact hexact
  | cons e after ih =>
    apply ih
    · exact exactThrough_apply_after e (hafter e List.mem_cons_self) hexact
    · intro later hlater
      exact hafter later (List.mem_cons_of_mem e hlater)

theorem replay_append (s : Snapshot R) (before after : List (Event R)) :
    replay s (before ++ after) = replay (replay s before) after := by
  unfold replay
  exact List.foldl_append

/-- An exact base plus only latest rows after `k` is the complete snapshot. -/
theorem resume_eq_of_exactThrough {k : Cursor} {base current : Snapshot R}
    (hexact : ExactThrough k base current) : resume k base current = current := by
  funext path device
  cases hcurrent : current path device with
  | none =>
    rw [resume, hcurrent]
    exact hexact.1 path device hcurrent
  | some row =>
    simp only [resume, hcurrent]
    by_cases hafter : k.sequence device < row.sequence
    · rw [ite_eq_left hafter]
    · rw [ite_eq_right hafter]
      exact hexact.2 path device row hcurrent (Nat.le_of_not_gt hafter)

/-- Splitting at a durable cursor and applying only later latest rows replays
the whole history. The suffix bound is precisely the no-forgotten-rows and
no-sequence-rollback condition. -/
theorem resume_append (k : Cursor) (before after : List (Event R))
    (hafter : ∀ e ∈ after, k.sequence e.device < e.sequence) :
    resume k (replay ReferenceIndex.empty before) (replay ReferenceIndex.empty (before ++ after)) =
      replay ReferenceIndex.empty (before ++ after) := by
  rw [replay_append]
  apply resume_eq_of_exactThrough
  exact exactThrough_replay_after after (exactThrough_refl k _) hafter

/-- Durable incremental resume from an exact snapshot through `k`, using a
complete latest-per-name snapshot at `n`. -/
theorem resume_complete_latest (k n : Cursor) (before after : List (Event R))
    (base current : Snapshot R) (hbase : base = replay ReferenceIndex.empty before)
    (hcurrent : CompleteLatestAt n (before ++ after) current) (hsplit : ValidSplit k before after) :
    resume k base current = current := by
  rw [hbase, hcurrent.1]
  exact resume_append k before after hsplit.2.2.2

/-- A durable batch is a complete list of events. -/
abbrev Batch (R : Type) :=
  List (Event R)

/-- Replay complete batches in order. -/
def replayBatches (s : Snapshot R) (batches : List (Batch R)) : Snapshot R :=
  replay s batches.flatten

/-- Batch generalization: restart from any complete batch prefix. No partial
batch is needed, and the same latest-row filter reconstructs the current view. -/
theorem resume_complete_batches (k n : Cursor) (before after : List (Batch R))
    (base current : Snapshot R) (hbase : base = replayBatches ReferenceIndex.empty before)
    (hcurrent : CompleteLatestAt n (before ++ after).flatten current)
    (hsplit : ValidSplit k before.flatten after.flatten) : resume k base current = current := by
  apply resume_complete_latest k n before.flatten after.flatten base current
  · exact hbase
  · simpa only [List.flatten_append] using hcurrent
  · exact hsplit

/-!
## Counterexamples

Both examples use one name and one device. They are executable, decidable
witnesses rather than assumptions about stock.
-/

/-- A generation-1 row already contained in the durable base. -/
def oldLive : Event Nat :=
  { generation := 1, device := 0, sequence := 4, path := "a", value := .live 10 }

/-- The old durable cursor is past sequence four. -/
def oldCursor : Cursor :=
  { generation := fun _ => 1, sequence := fun _ => 5 }

/-- A generation reset rolls the same device's sequence back to one. -/
def resetLive : Event Nat :=
  { generation := 2, device := 0, sequence := 1, path := "a", value := .live 20 }

/-- After a generation reset, the new latest row is not after the old cursor.
Keeping it out of the delta incorrectly resurrects the old generation's row. -/
theorem generation_reset_counterexample :
    resume oldCursor (replay ReferenceIndex.empty [oldLive])
          (replay ReferenceIndex.empty [oldLive, resetLive]) "a" 0 =
        some { revision := Value.live 10, sequence := 4 } ∧
      replay ReferenceIndex.empty [oldLive, resetLive] "a" 0 =
        some { revision := Value.live 20, sequence := 1 } := by
  decide

/-- A deletion in the same generation, strictly after the old cursor. -/
def deleted : Event Nat :=
  { generation := 1, device := 0, sequence := 6, path := "a", value := .tombstone 10 }

/-- If a supposedly complete latest snapshot silently omits the deleted name,
there is no delta row to install. The stale live base row survives instead of
the explicit tombstone. -/
theorem omitted_tombstone_counterexample :
    resume oldCursor (replay ReferenceIndex.empty [oldLive]) ReferenceIndex.empty "a" 0 =
        some { revision := Value.live 10, sequence := 4 } ∧
      replay ReferenceIndex.empty [oldLive, deleted] "a" 0 =
        some { revision := Value.tombstone 10, sequence := 6 } := by
  decide

end Resume

end Syncomatic
