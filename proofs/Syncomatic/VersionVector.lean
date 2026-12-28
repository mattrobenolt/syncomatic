namespace Syncomatic

abbrev DeviceId :=
  Nat

abbrev VersionVector :=
  DeviceId -> Nat

def a : VersionVector := fun device =>
  match device with
  | 1 => 5
  | 2 => 3
  | _ => 0

def b : VersionVector := fun device =>
  match device with
  | 1 => 4
  | 2 => 7
  | _ => 0

def merge (a b : VersionVector) : VersionVector := fun device => max (a device) (b device)

theorem merge_commutative (a b : VersionVector) : merge a b = merge b a := by
  funext device
  unfold merge
  exact Nat.max_comm (a device) (b device)

theorem merge_idempotent (a : VersionVector) : merge a a = a := by
  funext device
  unfold merge
  exact Nat.max_self (a device)

theorem merge_associative (a b c : VersionVector) : merge (merge a b) c = merge a (merge b c) := by
  funext device
  unfold merge
  exact Nat.max_assoc (a device) (b device) (c device)

def covers (newer older : VersionVector) : Prop :=
  forall device : DeviceId, older device <= newer device

theorem merge_covers_left (a b : VersionVector) : covers (merge a b) a := by
  intro device
  unfold merge
  exact Nat.le_max_left (a device) (b device)

theorem merge_covers_right (a b : VersionVector) : covers (merge a b) b := by
  intro device
  unfold merge
  exact Nat.le_max_right (a device) (b device)

theorem covers_merge {c a b : VersionVector} (ha : covers c a) (hb : covers c b) :
    covers c (merge a b) := by
  intro device
  unfold merge
  exact Nat.max_le.mpr (And.intro (ha device) (hb device))

theorem merge_eq_left_iff (a b : VersionVector) : merge a b = a <-> covers a b := by
  constructor
  · intro h
    intro device
    have hd : max (a device) (b device) = a device := congrFun h device
    calc
      b device <= max (a device) (b device) := Nat.le_max_right (a device) (b device)
      _ = a device := hd
  · intro h
    funext device
    unfold merge
    exact Nat.max_eq_left (h device)

-- Device 2 is 7 in b and 3 in a, so a does not cover b.
-- Device 1 is 5 in a and 4 in b, so b does not cover a.
theorem a_b_concurrent : ¬covers a b ∧ ¬covers b a := by
  constructor
  · intro h
    have h2 : b 2 <= a 2 := h 2
    exact absurd h2 (by decide)
  · intro h
    have h1 : a 1 <= b 1 := h 1
    exact absurd h1 (by decide)

end Syncomatic
