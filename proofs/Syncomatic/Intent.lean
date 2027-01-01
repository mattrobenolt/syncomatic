/-!
# Sandbox write intents

A durable row contains an exact revision and optional content. `content = none`
is a deletion/tombstone value, not a missing recovery result: the row still
has its revision. The disk uses the same optional-content representation.

A prepared intent is durable before the atomic disk replacement. Recovery
compares observed content with the intent first, then with the old row. Thus
an equal-content rewrite still completes with the intent's exact revision,
rather than acquiring a fresh revision from a scan. Unrecognized content fails
closed. Crashes leave these durable fields unchanged, so the same recovery
argument applies at every protocol boundary.
-/

namespace Syncomatic

namespace Intent

/-- A durable row: an exact revision (for example, a version vector) and its
optional content. -/
structure Row (R C : Type) where
  revision : R
  content : Option C

/-- The durable row, optional prepared intent, and observed disk content. -/
structure State (R C : Type) where
  durable : Row R C
  intent : Option (Row R C)
  disk : Option C

/-- The initial aligned state. -/
def initial (old : Row R C) : State R C :=
  { durable := old, intent := none, disk := old.content }

/-- Choose the row represented by the observed content. Intent priority is
significant when both rows have equal content. -/
def select [DecidableEq C] (old : Row R C) (intent : Option (Row R C)) (disk : Option C) :
    Option (Row R C) :=
  match intent with
  | some new =>
    if disk = new.content then some new else if disk = old.content then some old else none
  | none => if disk = old.content then some old else none

/-- Recover by installing the selected row and consuming the intent. The outer
`none` is failure; an inner `content = none` is a valid tombstone. -/
def recover [DecidableEq C] (s : State R C) : Option (State R C) :=
  match select s.durable s.intent s.disk with
  | none => none
  | some row => some { durable := row, intent := none, disk := s.disk }

/-- A state from which content-based recovery can make a choice. -/
def Recoverable (s : State R C) : Prop :=
  s.disk = s.durable.content ∨ ∃ new, s.intent = some new ∧ s.disk = new.content

/-- The selected durable row describes exactly the observed disk content. -/
theorem select_agrees [DecidableEq C] {old : Row R C} {intent : Option (Row R C)} {disk : Option C}
    {row : Row R C} (h : select old intent disk = some row) : row.content = disk := by
  cases intent with
  | none =>
    by_cases hDisk : disk = old.content
    · rw [select, ite_eq_left hDisk] at h
      cases h
      exact hDisk.symm
    · rw [select, ite_eq_right hDisk] at h
      contradiction
  | some new =>
    by_cases hNew : disk = new.content
    · rw [select, ite_eq_left hNew] at h
      cases h
      exact hNew.symm
    · by_cases hOld : disk = old.content
      · rw [select, ite_eq_right hNew, ite_eq_left hOld] at h
        cases h
        exact hOld.symm
      · rw [select, ite_eq_right hNew, ite_eq_right hOld] at h
        contradiction

/-- Recovery never installs a row inconsistent with the observed disk. -/
theorem recover_durable_agrees [DecidableEq C] {s t : State R C} (h : recover s = some t) :
    t.durable.content = t.disk := by
  cases hSelect : select s.durable s.intent s.disk with
  | none => simp [recover, hSelect] at h
  | some row =>
    have hAgree : row.content = s.disk := select_agrees hSelect
    simp [recover, hSelect] at h
    cases h
    exact hAgree

/-- If the observed content is the intent's content, recovery finishes the
intent, including when the old row has the same content. -/
theorem recover_intent [DecidableEq C] (old new : Row R C) (disk : Option C)
    (hDisk : disk = new.content) : recover ⟨old, some new, disk⟩ = some ⟨new, none, disk⟩ := by
  simp [recover, select, hDisk]

/-- Equal-content versions are not ambiguous: intent priority selects the new
exact row rather than falling back to the old row. -/
theorem recover_equal_content [DecidableEq C] (old new : Row R C)
    (hSame : old.content = new.content) :
    recover ⟨old, some new, old.content⟩ = some ⟨new, none, old.content⟩ := by
  exact recover_intent old new old.content hSame

/-- After the atomic rename/delete, recovery preserves the desired revision
exactly; no scan-generated revision can replace it. -/
theorem recover_after_rename_revision [DecidableEq C] (old new : Row R C) :
    (recover ⟨old, some new, new.content⟩).map (fun s => s.durable.revision) =
      some new.revision := by
  rw [recover_intent old new new.content rfl]
  rfl

/-- Recovery of an already aligned, intent-free state is a no-op. -/
theorem recover_aligned [DecidableEq C] (row : Row R C) (disk : Option C)
    (hDisk : disk = row.content) : recover ⟨row, none, disk⟩ = some ⟨row, none, disk⟩ := by
  simp [recover, select, hDisk]

/-- Recovery is idempotent, including after it has consumed an intent. -/
theorem recover_idempotent [DecidableEq C] (s : State R C) :
    (recover s).bind recover = recover s := by
  cases hSelect : select s.durable s.intent s.disk with
  | none => simp [recover, hSelect]
  | some row =>
    have hAgree : row.content = s.disk := select_agrees hSelect
    have hRecover : recover s = some ⟨row, none, s.disk⟩ := by simp [recover, hSelect]
    rw [hRecover]
    exact recover_aligned row s.disk hAgree.symm

/-- Content matching neither the intent nor the old row fails closed. This
also covers the no-intent case by choosing `intent = none`. -/
theorem recover_fail_closed [DecidableEq C] (old : Row R C) (intent : Option (Row R C))
    (disk : Option C) (hOld : disk ≠ old.content)
    (hIntent : ∀ new, intent = some new → disk ≠ new.content) :
    recover ⟨old, intent, disk⟩ = none := by
  cases intent with
  | none => simp [recover, select, hOld]
  | some new =>
    have hNew : disk ≠ new.content := hIntent new rfl
    simp [recover, select, hOld, hNew]

/-- Every recoverable state has a successful recovery. -/
theorem recover_of_recoverable [DecidableEq C] {s : State R C} (h : Recoverable s) :
    ∃ t, recover s = some t := by
  rcases s with ⟨old, intent, disk⟩
  change disk = old.content ∨ ∃ new, intent = some new ∧ disk = new.content at h
  rcases h with hOld | ⟨new, hIntent, hNew⟩
  · cases intent with
    | none => exact ⟨⟨old, none, disk⟩, by simp [recover, select, hOld]⟩
    | some new =>
      by_cases hNew : disk = new.content
      · exact ⟨⟨new, none, disk⟩, by simp [recover, select, hNew]⟩
      · exact ⟨⟨old, none, disk⟩, by rw [recover, select, ite_eq_right hNew, ite_eq_left hOld]⟩
  · exact ⟨⟨new, none, disk⟩, by simp [recover, select, hIntent, hNew]⟩

/-- Protocol transitions. `replace` is one atomic content replacement or
 deletion; `commit` installs the exact intent row and consumes the intent.
 `crash` can occur at any boundary and changes no durable field. -/
inductive Step : State R C → State R C → Prop where
  | prepare (old new : Row R C) : Step ⟨old, none, old.content⟩ ⟨old, some new, old.content⟩
  | replace (old new : Row R C) : Step ⟨old, some new, old.content⟩ ⟨old, some new, new.content⟩
  | commit (old new : Row R C) : Step ⟨old, some new, new.content⟩ ⟨new, none, new.content⟩
  | crash (s : State R C) : Step s s

/-- Zero or more protocol transitions, including crashes. -/
inductive Reachable : State R C → State R C → Prop where
  | refl (s : State R C) : Reachable s s
  | step {s t u : State R C} : Step s t → Reachable t u → Reachable s u

/-- Every protocol transition preserves recoverability. -/
theorem step_recoverable {s t : State R C} (hStep : Step s t) (h : Recoverable s) :
    Recoverable t := by
  cases hStep with
  | prepare old new => exact Or.inl rfl
  | replace old new => exact Or.inr ⟨new, rfl, rfl⟩
  | commit old new => exact Or.inl rfl
  | crash s => exact h

/-- The aligned initial state is recoverable. -/
theorem initial_recoverable (old : Row R C) : Recoverable (initial old) :=
  Or.inl rfl

/-- Recoverability survives every finite run, including a crash at any
boundary. -/
theorem reachable_recoverable {s t : State R C} (hReach : Reachable s t) (h : Recoverable s) :
    Recoverable t := by
  revert h
  induction hReach with
  | refl s =>
    intro h
    exact h
  | step hStep hReach ih =>
    intro h
    exact ih (step_recoverable hStep h)

/-- Consequently recovery succeeds after every reachable crash boundary. -/
theorem reachable_recover [DecidableEq C] {s t : State R C} (hReach : Reachable s t)
    (h : Recoverable s) : ∃ u, recover t = some u :=
  recover_of_recoverable (reachable_recoverable hReach h)

/-- In particular, every state reachable from an aligned old row can recover. -/
theorem initial_reachable_recover [DecidableEq C] {old : Row R C} {t : State R C}
    (hReach : Reachable (initial old) t) : ∃ u, recover t = some u :=
  reachable_recover hReach (initial_recoverable old)

/-!
## Private rename evidence after a crash

The aligned content-only proofs above remain the baseline for states without
intervening user writes. After a crash, an external write can make the
observed destination content equal to either candidate, including a revert.
The protocol therefore uses private staging observations as evidence instead:
consuming `incoming` is the atomic install rename, and creating `removed` is
the atomic deletion rename. These are assumptions about the private protocol
observation, not claims proved about an arbitrary filesystem or about
protection from tampering with the staging area.
-/

namespace Private

/-- A deterministic recovery that can inspect only the old row, pending row,
and observed destination content. -/
abbrev ContentOnlyRecovery (R C : Type) :=
  Row R C → Row R C → Option C → Row R C

/-- Content alone cannot distinguish an untouched pre-publication disk from a
post-publication revert to exactly the old content. If the revisions differ,
no deterministic content-only recovery can select the required old baseline
in the first case and the required pending baseline in the second: both cases
have identical inputs. -/
theorem no_content_only_recovery (choose : ContentOnlyRecovery R C) (old pending : Row R C)
    (hDifferent : old.revision ≠ pending.revision)
    (hBefore : (choose old pending old.content).revision = old.revision)
    (hAfterRevert : (choose old pending old.content).revision = pending.revision) : False :=
  hDifferent (hBefore.symm.trans hAfterRevert)

/-- Private install evidence supplies the distinction unavailable above. -/
inductive InstallEvidence where
  | incomingPresent
  | incomingConsumed

/-- Private deletion evidence supplies the analogous distinction. -/
inductive DeletionEvidence where
  | removedAbsent
  | removedCreated

/-- An incoming file still present selects the old baseline; consumption by
the private atomic rename selects the pending install. -/
def installBaseline (old new : Row R C) : InstallEvidence → Row R C
  | .incomingPresent => old
  | .incomingConsumed => new

/-- No removed marker selects the old baseline; creation by the private
atomic rename selects the pending deletion. -/
def deletionBaseline (old new : Row R C) : DeletionEvidence → Row R C
  | .removedAbsent => old
  | .removedCreated => new

/-- Private install evidence recovers both sides of the content-only
ambiguity, with exact revisions. -/
theorem install_private_recovery (old new : Row R C) :
    (installBaseline old new .incomingPresent).revision = old.revision ∧
      (installBaseline old new .incomingConsumed).revision = new.revision :=
  ⟨rfl, rfl⟩

/-- Private deletion evidence likewise recovers both exact baselines. -/
theorem deletion_private_recovery (old new : Row R C) :
    (deletionBaseline old new .removedAbsent).revision = old.revision ∧
      (deletionBaseline old new .removedCreated).revision = new.revision :=
  ⟨rfl, rfl⟩

/-- A subsequent scan compares content; it does not choose the baseline. -/
inductive ScanResult where
  | clean
  | discrepancy

/-- Compare observed content with the content published in the chosen row. -/
def scan [DecidableEq C] (published observed : Option C) : ScanResult :=
  if observed = published then .clean else .discrepancy

/-- Any difference from published content is reported as a scan discrepancy. -/
theorem scan_discrepancy [DecidableEq C] (published observed : Option C)
    (h : observed ≠ published) : scan published observed = .discrepancy := by simp [scan, h]

end Private

end Intent

end Syncomatic
