import Syncomatic.Transaction

/-!
# Checkpoint replacement

A checkpoint snapshot stores a compact index at a durable boundary. Replacing
the snapshot is modelled as an atomic rename: a reader sees either the old
generation or the new one, never a mixture.

The model is logical. It covers no file contents, file system operations,
fsync, compaction or corruption. It assumes that durable history is an
append-only sequence of complete batches (`Transaction`), that a snapshot is a
valid compact index, and that atomic rename installs one complete snapshot whose
expanded reference view equals the durable prefix it replaces.

Under those assumptions a snapshot is observationally transparent: replaying any
future batch suffix yields the same expanded reference view as the durable
prefix and stays valid, even when the snapshot's row structure differs from the
prefix's compact recovery.
-/

namespace Syncomatic

namespace Checkpoint

/-- A valid compact-index snapshot. -/
structure Snapshot (R : Type) [DecidableEq R] where
  state : CompactIndex R
  valid : CompactIndex.Valid state

namespace Snapshot

variable {R : Type} [DecidableEq R]

/-- Expanded reference view of a snapshot. -/
def expand (s : Snapshot R) : ReferenceIndex R :=
  CompactIndex.expand s.state

/-- Replay a future batch suffix on top of a snapshot. -/
def recover (s : Snapshot R) (suffix : Transaction.History R) : CompactIndex R :=
  CompactIndex.replay s.state suffix.flatten

/-- Replaying a suffix on a snapshot expands to reference replay from its
expanded view. -/
theorem expand_recover (s : Snapshot R) (suffix : Transaction.History R) :
    CompactIndex.expand (s.recover suffix) = ReferenceIndex.replay s.expand suffix.flatten := by
  unfold recover Snapshot.expand
  exact CompactIndex.expand_replay s.state suffix.flatten s.valid

/-- Replaying any suffix on a valid snapshot remains valid. -/
theorem recover_valid (s : Snapshot R) (suffix : Transaction.History R) :
    CompactIndex.Valid (s.recover suffix) :=
  CompactIndex.replay_valid s.state suffix.flatten s.valid

end Snapshot

/-- Reference recovery of appended histories replays the suffix on the earlier
reference recovery. -/
theorem referenceRecover_append {R : Type} (before suffix : Transaction.History R) :
    Transaction.referenceRecover (before ++ suffix) =
      ReferenceIndex.replay (Transaction.referenceRecover before) suffix.flatten := by
  unfold Transaction.referenceRecover ReferenceIndex.replay
  rw [List.flatten_append, List.foldl_append]

variable {R : Type} [DecidableEq R]

/-- Any valid compact index and any valid snapshot with the same expanded
reference view are observationally equivalent under every future change suffix. -/
theorem replay_transparent (base : CompactIndex R) (snapshot : Snapshot R)
    (future : List (Change R)) (hbase : CompactIndex.Valid base)
    (hsame : CompactIndex.expand snapshot.state = CompactIndex.expand base) :
    CompactIndex.expand (CompactIndex.replay snapshot.state future) =
        CompactIndex.expand (CompactIndex.replay base future) ∧
      CompactIndex.Valid (CompactIndex.replay snapshot.state future) := by
  constructor
  · rw [CompactIndex.expand_replay snapshot.state future snapshot.valid,
      CompactIndex.expand_replay base future hbase, hsame]
  · exact CompactIndex.replay_valid snapshot.state future snapshot.valid

/-- Replacing a durable prefix by any valid snapshot with the same expanded
reference view is observationally transparent under arbitrary future batches. -/
theorem replace_transparent (before : Transaction.History R) (snapshot : Snapshot R)
    (suffix : Transaction.History R)
    (hsame : snapshot.expand = Transaction.referenceRecover before) :
    CompactIndex.expand (snapshot.recover suffix) =
        CompactIndex.expand (Transaction.recoverHistory (before ++ suffix)) ∧
      CompactIndex.Valid (snapshot.recover suffix) := by
  constructor
  · rw [Snapshot.expand_recover, hsame, ← referenceRecover_append, ←
      Transaction.expand_recoverHistory]
  · exact Snapshot.recover_valid snapshot suffix

/-- At an atomic rename boundary, the old generation (`old` plus batches
committed before the rename) and the new generation (`snapshot` plus future
batches) have the same expanded reference view, and the new generation remains
valid. -/
theorem rename_boundary (old : CompactIndex R) (between future : Transaction.History R)
    (snapshot : Snapshot R) (hold : CompactIndex.Valid old)
    (hsame :
      CompactIndex.expand snapshot.state =
        CompactIndex.expand (CompactIndex.replay old between.flatten)) :
    CompactIndex.expand (CompactIndex.replay old (between ++ future).flatten) =
        CompactIndex.expand (snapshot.recover future) ∧
      CompactIndex.Valid (snapshot.recover future) := by
  have hbase : CompactIndex.Valid (CompactIndex.replay old between.flatten) :=
    CompactIndex.replay_valid old between.flatten hold
  have hsplit :
    CompactIndex.replay old (between ++ future).flatten =
      CompactIndex.replay (CompactIndex.replay old between.flatten) future.flatten := by
    rw [List.flatten_append]
    exact Transaction.replay_append old between.flatten future.flatten
  have htransparent :=
    replay_transparent (CompactIndex.replay old between.flatten) snapshot future.flatten hbase hsame
  rw [hsplit]
  exact ⟨htransparent.1.symm, htransparent.2⟩

end Checkpoint

end Syncomatic
