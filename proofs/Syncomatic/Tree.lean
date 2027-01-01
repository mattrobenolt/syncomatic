/-!
# Partial tree-plan execution

A tree is just a function from paths to node types.  The parent relation is
arbitrary: it need not be acyclic, finite, or derived from path syntax.  A
valid tree has a directory at every parent of a live node; parentless nodes
are roots.

An intermediate tree chooses the desired value at applied paths and the
initial value elsewhere.  A plan supplies an order relation.  Creation of a
child whose parent is not initially a directory requires the parent operation
to precede the child operation.  Deletion of a live child whose parent becomes
non-directory requires the child operation to precede the parent operation.
Every prefix-closed applied predicate, including a crash cut, therefore gives
a valid intermediate tree.  This is a model of plan ordering, not a syscall
or filesystem-semantics proof.
-/

namespace Syncomatic

/-- The node kinds relevant to tree safety. -/
inductive Node where
  | absent
  | directory
  | regular
  | symlink
  deriving DecidableEq, Repr

/-- A tree maps each path to its current node kind. -/
abbrev Tree (P : Type) :=
  P → Node

namespace Tree

/-- Every parent of a live node is a directory.  There is no assumption about
the shape or acyclicity of `Parent`. -/
def Valid {P : Type} (Parent : P → P → Prop) (tree : Tree P) : Prop :=
  ∀ {child parent}, Parent child parent → tree child ≠ .absent → tree parent = .directory

/-- At a cut, use the desired value exactly where `applied` holds. -/
def intermediate {P : Type} (old new : Tree P) (applied : P → Prop) [DecidablePred applied] :
    Tree P := fun path => if applied path then new path else old path

/-- If a path is applied, every earlier path is also applied. -/
def PrefixClosed {P : Type} (before : P → P → Prop) (applied : P → Prop) : Prop :=
  ∀ {earlier later}, before earlier later → applied later → applied earlier

/-- Creating a child under an initially non-directory parent is ordered after
the parent operation. -/
def CreationParentFirst {P : Type} (Parent : P → P → Prop) (old new : Tree P)
    (before : P → P → Prop) : Prop :=
  ∀ {child parent},
    Parent child parent →
      old child = .absent → new child ≠ .absent → old parent ≠ .directory → before parent child

/-- Deleting a live child whose parent becomes non-directory is ordered before
the parent operation. -/
def DeletionChildFirst {P : Type} (Parent : P → P → Prop) (old new : Tree P)
    (before : P → P → Prop) : Prop :=
  ∀ {child parent},
    Parent child parent →
      old child ≠ .absent → new child = .absent → new parent ≠ .directory → before child parent

/-- Every prefix of a validated plan is valid, including a crash cut.  The
proof has four cases.  If the child is applied, desired validity handles an
applied parent; otherwise creation ordering (or initial validity for an old
child) handles an unapplied parent.  If the child is not applied, initial
validity handles an unapplied parent; otherwise desired validity shows that
the child is deleted when the new parent is non-directory, and deletion
ordering gives a contradiction. -/
theorem prefix_valid {P : Type} (Parent : P → P → Prop) (old new : Tree P) (before : P → P → Prop)
    (applied : P → Prop) [DecidablePred applied] (hInitial : Valid Parent old)
    (hDesired : Valid Parent new) (hCreation : CreationParentFirst Parent old new before)
    (hDeletion : DeletionChildFirst Parent old new before) (hClosed : PrefixClosed before applied) :
    Valid Parent (intermediate old new applied) := by
  intro child parent hParent hLive
  by_cases hChild : applied child
  · have hNewChild : new child ≠ .absent := by simpa [intermediate, hChild] using hLive
    by_cases hParentApplied : applied parent
    · simpa [intermediate, hParentApplied] using hDesired hParent hNewChild
    · have hOldParent : old parent = .directory := by
        by_cases hOldChild : old child = .absent
        · by_cases hOldParent : old parent = .directory
          · exact hOldParent
          · exfalso
            have hBefore := hCreation hParent hOldChild hNewChild hOldParent
            exact hParentApplied (hClosed hBefore hChild)
        · exact hInitial hParent hOldChild
      simp [intermediate, hParentApplied, hOldParent]
  · have hOldChild : old child ≠ .absent := by simpa [intermediate, hChild] using hLive
    by_cases hParentApplied : applied parent
    · have hNewParent : new parent = .directory := by
        by_cases hNewParent : new parent = .directory
        · exact hNewParent
        · exfalso
          have hNewChild : new child = .absent := by
            by_cases hNewChild : new child = .absent
            · exact hNewChild
            · exfalso
              exact hNewParent (hDesired hParent hNewChild)
          have hBefore := hDeletion hParent hOldChild hNewChild hNewParent
          exact hChild (hClosed hBefore hParentApplied)
      simpa [intermediate, hParentApplied] using hNewParent
    · have hOldParent := hInitial hParent hOldChild
      simp [intermediate, hParentApplied, hOldParent]

namespace Naive

/-- Two paths are enough to model a BEP child arriving before its parent. -/
inductive Path where
  | parent
  | child
  deriving DecidableEq, Repr

/-- The only parent edge is `child → parent`. -/
def Parent (c p : Path) : Prop :=
  c = .child ∧ p = .parent

/-- Initially neither path exists. -/
def initial : Tree Path := fun _ => .absent

/-- The desired tree has a directory parent and a regular child. -/
def desired : Tree Path
  | .parent => .directory
  | .child => .regular

/-- Naive input order has applied only the child at this cut. -/
def applied : Path → Prop := fun path => path = .child

instance : DecidablePred applied := fun path => by
  unfold applied
  infer_instance

theorem initial_valid : Valid Parent initial := by
  intro c p hParent hLive
  simp [initial] at hLive

theorem desired_valid : Valid Parent desired := by
  intro c p hParent hLive
  cases c <;> cases p <;> simp [Parent, desired] at *

/-- The child-first cut exposes a live regular child below an absent parent. -/
theorem child_first_exposes_missing_parent :
    intermediate initial desired applied .child = .regular ∧
      intermediate initial desired applied .parent = .absent := by
  simp [intermediate, initial, desired, applied]

/-- Hence naive input order is not a valid partial execution. -/
theorem child_first_invalid : ¬Valid Parent (intermediate initial desired applied) := by
  intro hValid
  have hDirectory :=
    hValid (child := .child) (parent := .parent) ⟨rfl, rfl⟩
      (by simp [intermediate, desired, applied])
  simp [intermediate, initial, applied] at hDirectory

end Naive

end Tree

end Syncomatic
