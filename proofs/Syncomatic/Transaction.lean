import Syncomatic.CompactIndex

/-!
# Transactional batch log

This file models the logical commit path for a single-writer append-only log
of index batches. It is deliberately logical rather than byte-level: a batch
is a list of changes, durability means the whole batch appears in the durable
history, and recovery replays complete durable batches through
`CompactIndex.replay`.

Assumptions:

* One writer has at most one batch in flight.
* The durable log is append-only and stores only complete batches. It never
  drops or corrupts an already durable prefix and never exposes a partial
  batch.
* A `pending` batch is volatile. Starting a flush moves it to `flushing`;
  completing the flush appends the whole batch to durable history and marks it
  `committed` but not yet acknowledged. `acked` is a high-water mark over
  durable history, not a per-batch acknowledgement record: `acknowledge` sets
  it to the durable history after the batch is durable. A crash after a
  durable batch but before acknowledgement can therefore keep that batch
  durable while leaving `acked` at the earlier high-water mark; a later
  acknowledgement advances `acked` over all durable batches then present.
* A crash discards the current phase and returns to `idle` without advancing
  `acked`. A crash while idle or pending keeps the old durable history. A crash
  while flushing may either lose the batch or keep the whole batch, because
  the outcome is unknown until acknowledgement. A crash while committed keeps
  the durable batch.
* Recovery reads only the durable complete batches in commit order. It ignores
  pending, flushing and acknowledgement state.

The model does not cover bytes, fsync errors, concurrent readers, multiple
writers, disk corruption or compaction.
-/

namespace Syncomatic

namespace Transaction

/-- A complete batch of index changes. -/
abbrev Batch (R : Type) :=
  List (Change R)

/-- Durable history is an append-only list of complete batches. -/
abbrev History (R : Type) :=
  List (Batch R)

theorem replay_append [DecidableEq R] (s : CompactIndex R) (xs ys : List (Change R)) :
    CompactIndex.replay s (xs ++ ys) = CompactIndex.replay (CompactIndex.replay s xs) ys := by
  unfold CompactIndex.replay
  exact List.foldl_append

/-- Replay every complete batch in durable history from the empty index. -/
def recoverHistory [DecidableEq R] (history : History R) : CompactIndex R :=
  CompactIndex.replay CompactIndex.empty history.flatten

/-- Appending one complete batch replays only that whole batch on top of the
existing recovery. -/
theorem recoverHistory_append [DecidableEq R] (history : History R) (batch : Batch R) :
    recoverHistory (history ++ [batch]) = CompactIndex.replay (recoverHistory history) batch := by
  unfold recoverHistory
  rw [List.flatten_append]
  simp only [List.flatten_cons, List.flatten_nil, List.append_nil]
  exact replay_append CompactIndex.empty history.flatten batch

/-- The reference recovery replays the same durable change stream. -/
def referenceRecover (history : History R) : ReferenceIndex R :=
  ReferenceIndex.replay ReferenceIndex.empty history.flatten

/-- Compact recovery expanded to the reference view matches reference recovery. -/
theorem expand_recoverHistory [DecidableEq R] (history : History R) :
    CompactIndex.expand (recoverHistory history) = referenceRecover history := by
  unfold recoverHistory referenceRecover
  exact CompactIndex.expand_replay_empty history.flatten

/-- Volatile state of the single writer around the durable history. -/
inductive Phase (R : Type) where
  /-- No batch is in flight. -/
  | idle
  /-- A batch has been accepted by the writer but not yet flushed. -/
  | pending (batch : Batch R)
  /-- A flush has started; its crash outcome is not yet known. -/
  | flushing (batch : Batch R)
  /-- The batch is durable but has not yet been acknowledged; `acked` is still
  at its previous high-water mark. -/
  | committed (batch : Batch R)

/-- Durable complete batches, the acknowledged high-water mark, and the batch
in flight. In reachable states `acked` is a prefix of `durable`; it is a
high-water mark, not a per-batch acknowledgement log, so durable batches after
it may be unacknowledged (for example after a crash before acknowledgement). -/
structure Store (R : Type) where
  /-- Complete batches that are durable, in commit order. -/
  durable : History R
  /-- High-water mark of durable history acknowledged to the writer. -/
  acked : History R
  /-- Volatile batch in flight. -/
  phase : Phase R

/-- Initial state: empty durable and acknowledged history, writer idle. -/
def initial : Store R :=
  { durable := [], acked := [], phase := .idle }

/-- Recover the committed view by replaying the complete durable history.
Pending, flushing and acknowledgement state are ignored. -/
def recover [DecidableEq R] (s : Store R) : CompactIndex R :=
  recoverHistory s.durable

/-- Recovery depends only on durable history, not on volatile or
acknowledgement state. -/
theorem recover_only_durable [DecidableEq R] {s t : Store R} (h : s.durable = t.durable) :
    recover s = recover t := by
  unfold recover
  rw [h]

private theorem recover_append_durable [DecidableEq R] {s t : Store R} {batch : Batch R}
    (h : t.durable = s.durable ++ [batch]) : recover t = CompactIndex.replay (recover s) batch := by
  unfold recover
  rw [h]
  exact recoverHistory_append s.durable batch

/-- Expanded compact recovery matches the reference recovery of durable history. -/
theorem expand_recover [DecidableEq R] (s : Store R) :
    CompactIndex.expand (recover s) = referenceRecover s.durable :=
  expand_recoverHistory s.durable

/-- Crash outcomes. Flushing can lose the whole batch or keep the whole batch;
no outcome exposes a partial batch. -/
inductive Crash : Store R → Store R → Prop where
  | idle (durable acked : History R) : Crash ⟨durable, acked, .idle⟩ ⟨durable, acked, .idle⟩
  |
  pending (durable acked : History R) (batch : Batch R) :
    Crash ⟨durable, acked, .pending batch⟩ ⟨durable, acked, .idle⟩
  |
  flushingLost (durable acked : History R) (batch : Batch R) :
    Crash ⟨durable, acked, .flushing batch⟩ ⟨durable, acked, .idle⟩
  |
  flushingDurable (durable acked : History R) (batch : Batch R) :
    Crash ⟨durable, acked, .flushing batch⟩ ⟨durable ++ [batch], acked, .idle⟩
  |
  committed (durable acked : History R) (batch : Batch R) :
    Crash ⟨durable, acked, .committed batch⟩ ⟨durable, acked, .idle⟩

/-- Allowed transitions: staging, flushing, acknowledgement and every crash. -/
inductive Step : Store R → Store R → Prop where
  |
  stage (durable acked : History R) (batch : Batch R) :
    Step ⟨durable, acked, .idle⟩ ⟨durable, acked, .pending batch⟩
  |
  startFlush (durable acked : History R) (batch : Batch R) :
    Step ⟨durable, acked, .pending batch⟩ ⟨durable, acked, .flushing batch⟩
  |
  completeFlush (durable acked : History R) (batch : Batch R) :
    Step ⟨durable, acked, .flushing batch⟩ ⟨durable ++ [batch], acked, .committed batch⟩
  |
  acknowledge (durable acked : History R) (batch : Batch R) :
    Step ⟨durable, acked, .committed batch⟩ ⟨durable, durable, .idle⟩
  | crash {s t : Store R} : Crash s t → Step s t

/-- Zero or more allowed transitions, including crashes. -/
inductive Reachable : Store R → Store R → Prop where
  | refl (s : Store R) : Reachable s s
  | step {s t u : Store R} : Step s t → Reachable t u → Reachable s u

/-- Every allowed transition keeps durable history unchanged or appends one
complete batch. No transition exposes a partial batch. -/
theorem step_durable {s t : Store R} (h : Step s t) :
    s.durable = t.durable ∨ ∃ batch : Batch R, t.durable = s.durable ++ [batch] := by
  cases h with
  | stage => simp
  | startFlush => simp
  | completeFlush => simp
  | acknowledge => simp
  | crash hcrash => cases hcrash <;> simp

/-- A crash keeps durable history unchanged or appends one complete batch. -/
theorem crash_durable {s t : Store R} (h : Crash s t) :
    s.durable = t.durable ∨ ∃ batch : Batch R, t.durable = s.durable ++ [batch] :=
  step_durable (Step.crash h)

theorem step_durable_prefix {s t : Store R} (h : Step s t) : List.IsPrefix s.durable t.durable := by
  rcases step_durable h with hEq | ⟨batch, hEq⟩
  · rw [hEq]
    exact ⟨[], by simp⟩
  · rw [hEq]
    exact List.prefix_append s.durable [batch]

/-- Recovery after any allowed transition is either unchanged or replays one
whole batch on the previous recovery. -/
theorem step_recover [DecidableEq R] {s t : Store R} (h : Step s t) :
    recover t = recover s ∨
      ∃ batch : Batch R, recover t = CompactIndex.replay (recover s) batch := by
  rcases step_durable h with hEq | ⟨batch, hEq⟩
  · exact Or.inl (recover_only_durable (s := s) (t := t) hEq).symm
  · exact Or.inr ⟨batch, recover_append_durable hEq⟩

/-- A crash while flushing acts on the actual in-flight batch: recovery either
keeps the old durable prefix or replays that whole batch. -/
theorem crash_recover [DecidableEq R] {s t : Store R} {batch : Batch R}
    (hphase : s.phase = .flushing batch) (h : Crash s t) :
    recover t = recover s ∨ recover t = CompactIndex.replay (recover s) batch := by
  have hdurable : t.durable = s.durable ∨ t.durable = s.durable ++ [batch] := by
    cases h with
    | idle durable acked => cases hphase
    | pending durable acked b => cases hphase
    | flushingLost durable acked b =>
      cases hphase
      exact Or.inl rfl
    | flushingDurable durable acked b =>
      cases hphase
      exact Or.inr rfl
    | committed durable acked b => cases hphase
  rcases hdurable with hEq | hEq
  · exact Or.inl (recover_only_durable hEq)
  · exact Or.inr (recover_append_durable hEq)

/-- A crash never changes the acknowledged history. -/
theorem crash_acked_eq {s t : Store R} (h : Crash s t) : s.acked = t.acked := by cases h <;> rfl

/-- Any step that advances the acknowledged high-water mark sets it to the
already durable history and leaves durable history unchanged. -/
theorem step_acked_change_durable {s t : Store R} (h : Step s t) (hchange : s.acked ≠ t.acked) :
    t.acked = s.durable ∧ t.durable = s.durable := by
  cases h with
  | stage => exact absurd rfl hchange
  | startFlush => exact absurd rfl hchange
  | completeFlush => exact absurd rfl hchange
  | acknowledge => exact ⟨rfl, rfl⟩
  | crash hcrash => exact absurd (crash_acked_eq hcrash) hchange

private theorem acked_prefix_unchanged {s t : Store R} (hprefix : List.IsPrefix s.acked s.durable)
    (hAcked : s.acked = t.acked) (hDurable : List.IsPrefix s.durable t.durable) :
    List.IsPrefix t.acked t.durable ∧
      List.IsPrefix s.acked t.durable ∧ List.IsPrefix s.acked t.acked := by
  have hprefix' := List.IsPrefix.trans hprefix hDurable
  refine ⟨?_, hprefix', ?_⟩
  · rw [← hAcked]
    exact hprefix'
  · rw [← hAcked]
    exact ⟨[], by simp⟩

private theorem acked_prefix_advanced {s t : Store R} (hprefix : List.IsPrefix s.acked s.durable)
    (hAcked : t.acked = s.durable) (hDurable : t.durable = s.durable) :
    List.IsPrefix t.acked t.durable ∧
      List.IsPrefix s.acked t.durable ∧ List.IsPrefix s.acked t.acked := by
  refine ⟨?_, ?_, ?_⟩
  · rw [hAcked, hDurable]
    exact ⟨[], by simp⟩
  · rw [hDurable]
    exact hprefix
  · rw [hAcked]
    exact hprefix

/-- Every step preserves the acknowledged high-water mark as a prefix of
durable history, keeps previously acknowledged history durable, and never moves
the high-water mark backward. -/
theorem step_acked {s t : Store R} (hprefix : List.IsPrefix s.acked s.durable) (hstep : Step s t) :
    List.IsPrefix t.acked t.durable ∧
      List.IsPrefix s.acked t.durable ∧ List.IsPrefix s.acked t.acked := by
  cases hstep with
  | stage durable acked batch => exact acked_prefix_unchanged hprefix rfl ⟨[], by simp⟩
  | startFlush durable acked batch => exact acked_prefix_unchanged hprefix rfl ⟨[], by simp⟩
  | completeFlush durable acked batch =>
    exact acked_prefix_unchanged hprefix rfl (List.prefix_append durable [batch])
  | acknowledge durable acked batch => exact acked_prefix_advanced hprefix rfl rfl
  | crash hcrash =>
    exact
      acked_prefix_unchanged hprefix (crash_acked_eq hcrash)
        (step_durable_prefix (Step.crash hcrash))

/-- Any sequence of allowed transitions preserves the acknowledged high-water
mark as a prefix of durable history and keeps previously acknowledged history
durable. -/
theorem reachable_acked {s t : Store R} (h : Reachable s t)
    (hprefix : List.IsPrefix s.acked s.durable) :
    List.IsPrefix t.acked t.durable ∧ List.IsPrefix s.acked t.durable := by
  revert hprefix
  induction h with
  | refl =>
    intro hprefix
    exact ⟨hprefix, hprefix⟩
  | step hstep _ ih =>
    intro hprefix
    have hstepPrefix := step_acked hprefix hstep
    have htail := ih hstepPrefix.1
    exact ⟨htail.1, List.IsPrefix.trans hstepPrefix.2.2 htail.2⟩

/-- Every reachable state keeps its acknowledged high-water mark a prefix of
durable history. -/
theorem reachable_acked_prefix {s t : Store R} (h : Reachable s t)
    (hprefix : List.IsPrefix s.acked s.durable) : List.IsPrefix t.acked t.durable :=
  (reachable_acked h hprefix).1

/-- Acknowledged history remains a prefix of durable history after arbitrary
allowed transitions, including crashes. -/
theorem reachable_acked_remains_prefix {s t : Store R} (h : Reachable s t)
    (hprefix : List.IsPrefix s.acked s.durable) : List.IsPrefix s.acked t.durable :=
  (reachable_acked h hprefix).2

/-- The initial state satisfies the acknowledged-prefix invariant. -/
theorem initial_acked_prefix : List.IsPrefix (initial : Store R).acked initial.durable :=
  ⟨[], rfl⟩

/-- Every state reachable from the initial state keeps acknowledged history a
prefix of durable history. -/
theorem initial_reachable_acked {t : Store R} (h : Reachable (initial : Store R) t) :
    List.IsPrefix t.acked t.durable :=
  reachable_acked_prefix h initial_acked_prefix

end Transaction

end Syncomatic
