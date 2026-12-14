(* These claims depend on the concrete implementation of the model. *)
From Coq Require Import List.
Require Import Uov.
Import ListNotations.

Definition unit_matrix : matrix := fun _ _ => one.
Definition zero_matrix : matrix := fun _ _ => zero.
Definition unit_vector : vector := fun _ => one.
Definition zero_vector : vector := fun _ => zero.

(* One variable of each kind suffices to detect both ordering errors.
   A = Y = [1], B = [0], v = 0 and o = 1 give T = [1] but S = [0]. *)
Example diagonal_is_not_cancelled :
  upper unit_matrix 0 0 = one.
Proof. reflexivity. Qed.

Example wrong_transform_order_changes_target :
  let secret := central 1 unit_matrix zero_matrix unit_matrix in
  let wrong := upper (product 1 (transpose unit_matrix) secret) in
  public 1 1 unit_matrix zero_matrix wrong unit_vector unit_vector <> zero.
Proof. discriminate. Qed.

Example last_row_ends_at_table_boundary :
  row_start 96 96 = 4656 /\ row_start 64 64 = 2080.
Proof. vm_compute. split; reflexivity. Qed.

Example reference_field_row :
  firstn 19 arithmetic = repeat 0 19.
Proof. reflexivity. Qed.
