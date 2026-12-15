(* The four coefficients denote a0 + a1*x + a2*x^2 + a3*x^3.
   Multiplication by x reduces x^4 to x + 1. *)
From Coq Require Import List Bool Arith Lia Ring.
Import ListNotations.

Inductive F := word (a0 a1 a2 a3 : bool).
Definition zero := word false false false false.
Definition one := word true false false false.
Definition plusF a b :=
  match a,b with
  | word a0 a1 a2 a3, word b0 b1 b2 b3 =>
    word (xorb a0 b0) (xorb a1 b1) (xorb a2 b2) (xorb a3 b3)
  end.
Definition step a :=
  match a with word a0 a1 a2 a3 => word a3 (xorb a0 a3) a1 a2 end.
Definition times a b :=
  match b with word b0 b1 b2 b3 =>
    plusF (if b0 then a else zero)
      (plusF (if b1 then step a else zero)
        (plusF (if b2 then step (step a) else zero)
               (if b3 then step (step (step a)) else zero)))
  end.
Definition negate (x : F) := x.
Definition equal a b :=
  match a,b with
  | word a0 a1 a2 a3, word b0 b1 b2 b3 =>
    Bool.eqb a0 b0 && Bool.eqb a1 b1 && Bool.eqb a2 b2 && Bool.eqb a3 b3
  end.
Definition enumerate := map (fun n =>
  word (Nat.testbit n 0) (Nat.testbit n 1) (Nat.testbit n 2) (Nat.testbit n 3)) (seq 0 16).
Definition encode a :=
  match a with word a0 a1 a2 a3 =>
    (if a0 then 1 else 0) + (if a1 then 2 else 0) +
    (if a2 then 4 else 0) + (if a3 then 8 else 0)
  end.
Definition square a := times a a.
Definition inverse a := times (square a) (times (square (square a)) (square (square (square a)))).
Definition arithmetic := flat_map (fun a =>
  [encode (square a); encode (inverse a); if equal a zero then 0 else 1] ++
  map (fun b => encode (times a b)) enumerate) enumerate.

Lemma equal_correct a b : equal a b = true <-> a = b.
Proof.
  destruct a,b. cbn. rewrite !andb_true_iff, !Bool.eqb_true_iff.
  split; [intros [[[-> ->] ->] ->]|intros H; inversion H]; auto.
Qed.

Lemma all_elements f : forallb f enumerate = true -> forall a, f a = true.
Proof.
  rewrite forallb_forall. intros H a. apply H.
  destruct a as [[] [] [] []]; vm_compute; intuition.
Qed.

Local Infix "+" := plusF.
Local Infix "*" := times.
Lemma all2 f : forallb (fun x => forallb (f x) enumerate) enumerate = true ->
  forall x y, f x y = true.
Proof. intros H x. apply all_elements. exact (all_elements _ H x). Qed.

Lemma all3 f : forallb (fun x => forallb (fun y => forallb (f x y) enumerate) enumerate) enumerate = true ->
  forall x y z, f x y z = true.
Proof. intros H x. apply all2. exact (all_elements _ H x). Qed.

Lemma one_nonzero : one <> zero.
Proof. discriminate. Qed.

Lemma cancel a : a + a = zero.
Proof. destruct a as [[] [] [] []]; reflexivity. Qed.
Lemma field_inverse a : a * inverse a = if equal a zero then zero else one.
Proof. destruct a as [[] [] [] []]; reflexivity. Qed.

Lemma field_ring : ring_theory zero one plusF times plusF negate eq.
Proof.
  constructor; intros; try reflexivity; try apply cancel; apply equal_correct.
  - destruct x as [[] [] [] []]; reflexivity.
  - refine (all2 (fun a b => equal (a+b) (b+a)) _ x y). vm_compute. reflexivity.
  - refine (all3 (fun a b c => equal (a+(b+c)) ((a+b)+c)) _ x y z). vm_compute. reflexivity.
  - destruct x as [[] [] [] []]; reflexivity.
  - refine (all2 (fun a b => equal (a*b) (b*a)) _ x y). vm_compute. reflexivity.
  - refine (all3 (fun a b c => equal (a*(b*c)) ((a*b)*c)) _ x y z). vm_compute. reflexivity.
  - refine (all3 (fun a b c => equal ((a+b)*c) (a*c+b*c)) _ x y z). vm_compute. reflexivity.
Qed.

Add Ring field_ops : field_ring.

(* Arbitrary finite rectangular matrices. Every sum is over a declared prefix,
   so no axiom of functional extensionality or dimension equality is needed. *)
Definition vector := nat -> F.
Definition matrix := nat -> vector.
Definition transpose (a : matrix) : matrix := fun i j => a j i.
Definition addV (u v : vector) : vector := fun i => u i + v i.
Definition addM (a b : matrix) : matrix := fun i => addV (a i) (b i).
Fixpoint sum (n : nat) (f : vector) :=
  match n with 0 => zero | S k => sum k f + f k end.
Definition dot n (x y : vector) := sum n (fun i => x i * y i).
Definition act n (a : matrix) (x : vector) : vector := fun i => dot n (a i) x.
Definition product n (a b : matrix) : matrix := fun i j => dot n (a i) (transpose b j).
Definition form m n (a : matrix) x y := dot m x (act n a y).

Lemma sum_ext n (f g : vector) : (forall i, f i = g i) -> sum n f = sum n g.
Proof. intros H. induction n; cbn [sum]; [reflexivity|rewrite IHn, H; reflexivity]. Qed.

Lemma sum_add n (f g : vector) :
  sum n (fun i => f i + g i) = sum n f + sum n g.
Proof. induction n; cbn [sum]; [|rewrite IHn]; ring. Qed.

Lemma sum_scale n (x : F) (f : vector) :
  x * sum n f = sum n (fun i => x * f i).
Proof. induction n; cbn [sum]; [|rewrite <- IHn]; ring. Qed.

Lemma sum_swap m n (a : matrix) :
  sum m (fun i => sum n (fun j => a i j)) = sum n (fun j => sum m (fun i => a i j)).
Proof.
  induction m; cbn [sum].
  - induction n; cbn [sum]; [|rewrite <- IHn]; ring.
  - rewrite sum_add, IHm. reflexivity.
Qed.

Lemma dot_add n x y z :
  dot n x (addV y z) = dot n x y + dot n x z.
Proof.
  unfold dot, addV. rewrite <- sum_add. apply sum_ext. intros. ring.
Qed.

Lemma dot_comm n x y : dot n x y = dot n y x.
Proof. unfold dot. apply sum_ext. intros. ring. Qed.

Lemma form_transpose m n a x y :
  form m n a x y = form n m (transpose a) y x.
Proof.
  unfold form, act, dot, transpose.
  transitivity (sum m (fun i => sum n (fun j => x i * (a i j * y j)))).
  - apply sum_ext. intros. apply sum_scale.
  - rewrite (sum_swap m n (fun i j => x i * (a i j * y j))).
    apply sum_ext. intros. rewrite sum_scale. apply sum_ext. intros. ring.
Qed.

Lemma form_add_right m n a x y z :
  form m n a x (addV y z) = form m n a x y + form m n a x z.
Proof.
  unfold form, act. rewrite <- dot_add. unfold dot at 1 3.
  apply sum_ext. intros. unfold addV at 2. rewrite dot_add. reflexivity.
Qed.

Lemma form_add_left m n a x y z :
  form m n a (addV x y) z = form m n a x z + form m n a y z.
Proof.
  rewrite form_transpose, form_add_right.
  rewrite (form_transpose m n a x z), (form_transpose m n a y z). reflexivity.
Qed.

Lemma form_add_matrix m n a b x y :
  form m n (addM a b) x y = form m n a x y + form m n b x y.
Proof.
  unfold form, act, addM. rewrite <- dot_add. unfold dot at 1 3.
  apply sum_ext. intros. unfold addV at 2.
  rewrite dot_comm, dot_add, (dot_comm n y), (dot_comm n y). reflexivity.
Qed.

Lemma form_product m n k a b x y :
  form m k (product n a b) x y = form m n a x (act k b y).
Proof.
  unfold form, act. unfold dot at 1 3. apply sum_ext. intro i.
  change (x i * dot k (product n a b i) y = x i * form n k b (a i) y).
  rewrite form_transpose, dot_comm. unfold form, act, product.
  f_equal. unfold dot at 1 3. apply sum_ext. intros. rewrite dot_comm. reflexivity.
Qed.

(* Preserve each diagonal once, fold each strictly lower coefficient up. *)
Definition upper (a : matrix) : matrix := fun i j =>
  match Nat.compare i j with
  | Eq => a i j | Lt => a i j + a j i | Gt => zero
  end.
Definition lower (a : matrix) : matrix := fun i j =>
  if Nat.ltb j i then a i j else zero.

Lemma upper_quadratic n a x : form n n (upper a) x x = form n n a x x.
Proof.
  transitivity (form n n (addM (addM a (lower a)) (transpose (lower a))) x x).
  - unfold form, act, dot. apply sum_ext. intro i. f_equal. apply sum_ext. intro j.
    unfold upper, addM, addV, transpose, lower. f_equal.
    destruct (Nat.compare_spec i j) as [-> | H | H].
    + rewrite Nat.ltb_irrefl. ring.
    + rewrite (proj2 (Nat.ltb_lt i j) H), (proj2 (Nat.ltb_ge j i) (ltac:(lia))). ring.
    + rewrite (proj2 (Nat.ltb_lt j i) H), (proj2 (Nat.ltb_ge i j) (ltac:(lia))).
      rewrite cancel. ring.
  - rewrite !form_add_matrix, (form_transpose n n (lower a)).
    rewrite <- (Radd_assoc field_ring), cancel. ring.
Qed.

Lemma form_swap_actions v o a b r :
  form v o a (act o b r) r = form v o b (act o a r) r.
Proof. apply dot_comm. Qed.

Definition intermediate v a b y := addM b (product v a y).
Definition central v a b y := addM (intermediate v a b y) (product v (transpose a) y).
Definition oil_part v a b y := upper (product v (transpose y) (intermediate v a b y)).
Definition public v o a b c x r := form v v a x x + form v o b x r + form o o c r r.

(* x = vinegar, r = oil, d = Y r. The first transform produces the
   pure-oil correction. The second contributes the transposed cross term. *)
Theorem public_factors v o a b y x r :
  public v o a b (oil_part v a b y) (addV x (act o y r)) r =
  form v v a x x + form v o (central v a b y) x r.
Proof.
  unfold public, oil_part, central, intermediate.
  rewrite upper_quadratic, !form_add_matrix, !form_product.
  rewrite (form_transpose o v (transpose y)), (form_transpose v v (transpose a)).
  change (transpose (transpose y)) with y.
  change (transpose (transpose a)) with a.
  rewrite (form_swap_actions v o y).
  rewrite !form_add_left, !form_add_right, !form_add_matrix, !form_product.
  set (d := act o y r).
  set (q := form v v a d d + form v o b d r).
  transitivity (form v v a x x + (form v o b x r + form v v a x d + form v v a d x) + (q + q)).
  - unfold q, d. ring.
  - rewrite cancel. ring.
Qed.

(* The target h is one GF(16) element of the hash of message and salt. *)
Theorem solved_equation_verifies v o a b y x r h :
  form v o (central v a b y) x r = h + form v v a x x ->
  public v o a b (oil_part v a b y) (addV x (act o y r)) r = h.
Proof.
  intros H. rewrite public_factors, H, (Radd_comm field_ring h).
  rewrite (Radd_assoc field_ring), cancel. ring.
Qed.

(* The elementary row operations used on the augmented system preserve
   zero residuals. A zero pivot cannot be normalized. *)
Lemma normalize_nonzero p : p <> zero -> p * inverse p = one.
Proof.
  intro H. rewrite field_inverse. destruct (equal p zero) eqn:E.
  - apply equal_correct in E. contradiction.
  - reflexivity.
Qed.

Lemma normalize_preserves_solution p residual : p <> zero ->
  (inverse p * residual = zero <-> residual = zero).
Proof.
  intro H. split.
  - intro E. rewrite <- (Rmul_1_l field_ring residual), <- (normalize_nonzero p H),
      <- (Rmul_assoc field_ring), E. ring.
  - intro E. rewrite E. ring.
Qed.

Lemma add_row_preserves_solution pivot factor target :
  (pivot = zero /\ target + factor * pivot = zero) <->
  (pivot = zero /\ target = zero).
Proof.
  split; intros [-> H]; split; try reflexivity.
  - replace target with (target + factor * zero) by ring. exact H.
  - rewrite H. ring.
Qed.

(* The start of each row is the number of entries in all earlier rows.
   Work in naturals and separately bound the Rust usize intermediate. *)
Fixpoint row_start (d i : nat) : nat :=
  match i with 0 => 0 | S k => (row_start d k + (d - k))%nat end.

Lemma row_closed d i : i <= d ->
  (2 * row_start d i = i * (2*d - i + 1))%nat.
Proof.
  induction i; intros H; [reflexivity|].
  cbn [row_start].
  specialize (IHi (ltac:(lia))). nia.
Qed.

Theorem triangle_index d i j : i <= j -> j < d ->
  (i * (2*d - i + 1) / 2 + (j-i) = row_start d i + (j-i))%nat.
Proof.
  intros. rewrite <- row_closed by lia.
  rewrite Nat.mul_comm, Nat.div_mul by lia. reflexivity.
Qed.

Theorem triangle_in_bounds d i j : i <= j -> j < d ->
  (row_start d i + (j-i) < row_start d d)%nat.
Proof.
  intros. pose proof (row_closed d i (ltac:(lia))).
  pose proof (row_closed d d (ltac:(lia))). nia.
Qed.

Theorem parameter_width d i j :
  d <= 96 -> i <= j -> j < d ->
  (2*d <= 192 /\ i <= 2*d /\ i*(2*d-i+1) <= 96*193 /\
    row_start d i + (j-i) + 1 <= 4656)%nat.
Proof.
  intros. pose proof (triangle_in_bounds d i j (ltac:(lia)) (ltac:(lia))).
  pose proof (row_closed d d (ltac:(lia))). nia.
Qed.


Definition offset (n : nat) (f : vector) : vector := fun i => f (n + i)%nat.
Lemma split_sum n k f :
  sum (n+k)%nat f = sum n f + sum k (offset n f).
Proof.
  induction k; cbn [sum].
  - rewrite Nat.add_0_r. ring.
  - rewrite Nat.add_succ_r. cbn [sum]. rewrite IHk. unfold offset. ring.
Qed.

(* Back substitution for an upper-triangular system. Row k is solved
   after every row below it, with the diagonal inverted in the field. *)
Fixpoint back_substitute_from (fuel n : nat) (A : matrix) (b x : vector) : vector :=
  match fuel with
  | 0 => x
  | S q =>
      let tail := sum n (fun j => if Nat.ltb q j then A q j * x j else zero) in
      let value := inverse (A q q) * (b q + tail) in
      back_substitute_from q n A b (fun i => if Nat.eqb i q then value else x i)
  end.

Definition back_substitute n A b :=
  back_substitute_from n n A b (fun _ => zero).

Lemma sum_zero_below n f : (forall i, i < n -> f i = zero) -> sum n f = zero.
Proof.
  intros H. induction n as [|m IH]; cbn [sum].
  - reflexivity.
  - rewrite IH. 2:{ intros i Hi. apply H. lia. }
    rewrite (H m ltac:(lia)). ring.
Qed.

Lemma sum_split_at n k f : k < n ->
  sum n f = sum k f + f k + sum (n - S k) (offset (S k) f).
Proof.
  intros H.
  assert (Hn : (S k + (n - S k))%nat = n) by lia.
  replace (sum n f) with (sum (S k + (n - S k)) f) by (rewrite Hn; reflexivity).
  rewrite split_sum.
  change (sum (S k) f + sum (n - S k) (offset (S k) f) =
          sum (S k) f + sum (n - S k) (offset (S k) f)).
  reflexivity.
Qed.

Lemma sum_after n k f : k < n ->
  sum n (fun j => if Nat.ltb k j then f j else zero) =
  sum (n - S k) (offset (S k) f).
Proof.
  intros H. rewrite (sum_split_at n k (fun j => if Nat.ltb k j then f j else zero)) by lia.
  assert (Hbefore : sum k (fun j => if Nat.ltb k j then f j else zero) = zero).
  { apply sum_zero_below. intros j Hj.
    rewrite (proj2 (Nat.ltb_ge k j) (ltac:(lia))). reflexivity. }
  rewrite Hbefore, Nat.ltb_irrefl.
  replace (zero + zero +
    sum (n - S k) (offset (S k) (fun j => if Nat.ltb k j then f j else zero)))
    with (sum (n - S k) (offset (S k) (fun j => if Nat.ltb k j then f j else zero)))
    by ring.
  apply sum_ext. intros m. unfold offset.
  rewrite (proj2 (Nat.ltb_lt k (S k + m)) (ltac:(lia))). reflexivity.
Qed.

Lemma dot_upper n k A x : k < n -> (forall j, j < k -> A k j = zero) ->
  dot n (A k) x = A k k * x k + sum (n - S k) (offset (S k) (fun j => A k j * x j)).
Proof.
  intros Hn H. unfold dot.
  rewrite (sum_split_at n k (fun j => A k j * x j)) by lia.
  assert (Hbefore : sum k (fun j => A k j * x j) = zero).
  { apply sum_zero_below. intros j Hj. rewrite (H j Hj). ring. }
  rewrite Hbefore. ring.
Qed.

Lemma back_substitute_from_unchanged fuel n A b x i :
  fuel <= i -> back_substitute_from fuel n A b x i = x i.
Proof.
  revert x i. induction fuel as [|q IH]; intros x i H.
  - reflexivity.
  - cbn [back_substitute_from].
    rewrite (IH (fun j => if Nat.eqb j q then
        inverse (A q q) * (b q + sum n (fun u => if Nat.ltb q u then A q u * x u else zero))
        else x j) i ltac:(lia)).
    destruct (Nat.eqb i q) eqn:E.
    + apply Nat.eqb_eq in E. lia.
    + reflexivity.
Qed.

Lemma back_substitute_from_correct fuel n A b x :
  fuel <= n ->
  (forall k, k < fuel -> A k k <> zero) ->
  (forall k j, k < fuel -> j < k -> A k j = zero) ->
  forall k, k < fuel -> dot n (A k) (back_substitute_from fuel n A b x) = b k.
Proof.
  revert x. induction fuel as [|q IH]; intros x Hle Hdiag Htri k Hk.
  - lia.
  - cbn [back_substitute_from].
    set (tail := sum n (fun j => if Nat.ltb q j then A q j * x j else zero)).
    set (value := inverse (A q q) * (b q + tail)).
    set (x' := fun i => if Nat.eqb i q then value else x i).
    change (dot n (A k) (back_substitute_from q n A b x') = b k).
    destruct (Nat.lt_ge_cases k q) as [Hlt | Hge].
    + refine (IH x' _ _ _ k Hlt).
      * lia.
      * intros r Hr. apply Hdiag. lia.
      * intros r j Hr Hjr. apply Htri; lia.
    + assert (Hkq : k = q) by lia. subst k.
      assert (Hqn : q < n) by lia.
      rewrite (dot_upper n q A _ Hqn ltac:(intros j Hj; apply Htri; lia)).
      rewrite (back_substitute_from_unchanged q n A b x' q ltac:(lia)).
      assert (Hxq : x' q = value) by (unfold x'; rewrite Nat.eqb_refl; reflexivity).
      rewrite Hxq.
      assert (Htail : sum (n - S q)
          (offset (S q) (fun j => A q j * back_substitute_from q n A b x' j))
          = tail).
      { unfold tail. rewrite sum_after with (k:=q) (f:=fun j => A q j * x j) by lia.
        apply sum_ext. intros m. unfold offset.
        rewrite (back_substitute_from_unchanged q n A b x' (S q + m) ltac:(lia)).
        unfold x'. destruct (Nat.eqb (S q + m) q) eqn:E.
        - apply Nat.eqb_eq in E. lia.
        - reflexivity. }
      rewrite Htail.
      unfold value.
      rewrite (Rmul_assoc field_ring (A q q) (inverse (A q q)) (b q + tail)).
      rewrite normalize_nonzero by (apply Hdiag; lia).
      rewrite (Rmul_1_l field_ring (b q + tail)).
      rewrite <- (Radd_assoc field_ring (b q) tail tail).
      rewrite (cancel tail). ring.
Qed.

Theorem back_substitute_solves n A b :
  (forall k, k < n -> A k k <> zero) ->
  (forall k j, k < n -> j < k -> A k j = zero) ->
  forall k, k < n -> dot n (A k) (back_substitute n A b) = b k.
Proof.
  intros Hdiag Htri k Hk.
  eapply back_substitute_from_correct; eauto; lia.
Qed.

(* Elimination normalizes each pivot row, so the diagonal of the system
   handed to back substitution is one. *)
Theorem back_substitute_normalized_solves n A b :
  (forall k, k < n -> A k k = one) ->
  (forall k j, k < n -> j < k -> A k j = zero) ->
  forall k, k < n -> dot n (A k) (back_substitute n A b) = b k.
Proof.
  intros Hdiag Htri k Hk.
  apply (back_substitute_solves n A b).
  - intros r Hr. rewrite (Hdiag r Hr). exact one_nonzero.
  - exact Htri.
  - exact Hk.
Qed.

(* Streaming public evaluation. f i denotes one coefficient times the
   corresponding monomial. Window boundaries must not reset either index. *)
Fixpoint windows (sizes : list nat) (f : vector) : F :=
  match sizes with
  | [] => zero
  | n :: rest => sum n f + windows rest (offset n f)
  end.

Lemma windows_exact sizes f :
  windows sizes f = sum (fold_right Nat.add 0 sizes) f.
Proof.
  revert f. induction sizes; intro f; [reflexivity |].
  cbn [windows fold_right]. rewrite IHsizes, split_sum. reflexivity.
Qed.

(* 10,800 coefficients are generated by the seed. The last 2,080 are
   read from the compressed public key, starting at the next monomial. *)
Theorem streaming_matches_expanded f :
  windows (repeat 512 21 ++ [48; 2080]) f =
  sum (96*97/2 + 96*64 + 64*65/2)%nat f.
Proof. rewrite windows_exact. reflexivity. Qed.
