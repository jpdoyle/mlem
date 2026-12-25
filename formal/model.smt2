; A small abstract model of mlem's protocol and fixed-format arithmetic.
; This is not a proof of the ML-DSA or ML-KEM implementations. The
; cryptographic oracles below are idealized assumptions, stated explicitly.
; Run with formal/check.py, which limits the Z3 child to 256 MiB.

(set-logic ALL)
(set-option :produce-models true)

; Abstract cryptographic types and oracles.
(declare-sort Sk)
(declare-sort Vk)
(declare-sort Msg)
(declare-sort Sig)
(declare-sort Dk)
(declare-sort Ek)
(declare-sort Ct)
(declare-sort SS)
(declare-sort Pw)
(declare-sort MaybeDk)
(declare-sort MaybePw)

(declare-fun vk_of (Sk) Vk)
(declare-fun sign (Sk Msg Int) Sig)
(declare-fun verify (Vk Msg Int Sig) Bool)
(declare-fun ek_of (Dk) Ek)
(declare-fun encap (Ek SS) Ct)
(declare-fun decap (Dk Ct) SS)
(declare-fun pw (SS Msg) Pw)
(declare-fun some_dk (Dk) MaybeDk)
(declare-fun no_dk () MaybeDk)
(declare-fun some_pw (Pw) MaybePw)
(declare-fun no_pw () MaybePw)

; Ideal signature properties: an honest signature verifies its message,
; and does not verify a different message. Context is an abstract integer.
(assert (forall ((sk Sk) (m Msg) (c Int))
  (verify (vk_of sk) m c (sign sk m c))))
(assert (forall ((sk Sk) (m Msg) (m2 Msg) (c Int))
  (=> (verify (vk_of sk) m2 c (sign sk m c)) (= m2 m))))

; Ideal KEM correctness and an injective abstract password derivation.
; The latter is a collision-resistance assumption, not a BLAKE2b proof.
(assert (forall ((dk Dk) (ss SS))
  (= (decap dk (encap (ek_of dk) ss)) ss)))
(assert (forall ((s SS) (m Msg) (s2 SS) (m2 Msg))
  (=> (= (pw s m) (pw s2 m2)) (and (= s s2) (= m m2)))))

; Option constructors and injectivity of the public encapsulation key.
(assert (forall ((dk Dk)) (not (= (some_dk dk) no_dk))))
(assert (forall ((a Dk) (b Dk))
  (=> (= (some_dk a) (some_dk b)) (= a b))))
(assert (forall ((p Pw)) (not (= (some_pw p) no_pw))))
(assert (forall ((a Dk) (b Dk))
  (=> (= (ek_of a) (ek_of b)) (= a b))))

; Fixed on-disk layout arithmetic from keystore.rs and kex.rs.
(define-fun pk_len () Int 2592)
(define-fun ek_len () Int 1568)
(define-fun sig_len () Int 4627)
(define-fun pub_file_len () Int (+ pk_len ek_len sig_len))
(define-fun encaps_file_len () Int (+ ek_len pk_len ek_len sig_len))
(define-fun pub_ek_off () Int pk_len)
(define-fun pub_sig_off () Int (+ pk_len ek_len))
(define-fun sender_pk_off () Int ek_len)
(define-fun ct_off () Int (+ ek_len pk_len))
(define-fun sig_off () Int (+ ek_len pk_len ek_len))

; The cutoff is the largest multiple of 95 below 2^32. Since the
; accepted interval [0, cutoff) has cutoff values, divisibility by 95
; gives every residue exactly cutoff/95 preimages.
(define-fun ascii_chars () Int 95)
(define-fun accept_cutoff () Int
  (* (div 4294967296 ascii_chars) ascii_chars))

; Model the two-version decapsulation lookup in main.rs. The current
; key is tried first, then the retired key, then no key.
(declare-fun select2 (Ek Dk Dk) MaybeDk)
(assert (forall ((ek Ek) (current Dk) (retired Dk))
  (= (select2 ek current retired)
    (ite (= ek (ek_of current)) (some_dk current)
      (ite (= ek (ek_of retired)) (some_dk retired) no_dk)))))

; Model output only after signature and claimed-sender checks.
(declare-fun authenticated_decaps (Vk Msg Int Sig Dk Ct) MaybePw)
(assert (forall ((vk Vk) (m Msg) (c Int) (sig Sig) (dk Dk) (ct Ct))
  (= (authenticated_decaps vk m c sig dk ct)
    (ite (verify vk m c sig)
      (some_pw (pw (decap dk ct) m)) no_pw))))
(declare-fun decaps_for_sender (Vk Vk Msg Int Sig Dk Ct) MaybePw)
(assert (forall ((keyring Vk) (file Vk) (m Msg) (c Int) (sig Sig)
                 (dk Dk) (ct Ct))
  (= (decaps_for_sender keyring file m c sig dk ct)
    (ite (= file keyring)
      (authenticated_decaps file m c sig dk ct) no_pw))))

; Shared constants used by the property checks.
(declare-const sk Sk)
(declare-const other_vk Vk)
(declare-const msg Msg)
(declare-const tampered_msg Msg)
(declare-const ctx Int)
(declare-const dk Dk)
(declare-const old_dk Dk)
(declare-const new_dk Dk)
(declare-const ss SS)
(declare-const unknown_ek Ek)

; Sanity check: the assumptions and definitions are consistent.
(check-sat) ; expected: sat

; Fixed public-key and encapsulation layouts.
(push)
(assert (not (and (= pub_file_len 8787) (= encaps_file_len 10355)
                  (= pub_ek_off 2592) (= pub_sig_off 4160)
                  (= sender_pk_off 1568) (= ct_off 4160)
                  (= sig_off 5728))))
(check-sat) ; expected: unsat
(pop)

; Uniform-sampler cutoff and exact rejected-tail size.
(push)
(assert (not (and (= accept_cutoff 4294967290)
                  (= (mod accept_cutoff ascii_chars) 0)
                  (= (div accept_cutoff ascii_chars) 45210182)
                  (= (- 4294967296 accept_cutoff) 6)
                  (> (+ accept_cutoff ascii_chars) 4294967296))))
(check-sat) ; expected: unsat
(pop)

; KEM decapsulation recovers the encapsulated shared secret.
(push)
(assert (not (= (decap dk (encap (ek_of dk) ss)) ss)))
(check-sat) ; expected: unsat
(pop)

; A tampered message cannot produce a password from an honest signature.
(push)
(assert (not (= msg tampered_msg)))
(assert (not (= (authenticated_decaps (vk_of sk) tampered_msg ctx
                                      (sign sk msg ctx) dk
                                      (encap (ek_of dk) ss)) no_pw)))
(check-sat) ; expected: unsat
(pop)

; A sender name bound to a different verifying key produces no output.
(push)
(assert (not (= other_vk (vk_of sk))))
(assert (not (= (decaps_for_sender other_vk (vk_of sk) msg ctx
                                  (sign sk msg ctx) dk
                                  (encap (ek_of dk) ss)) no_pw)))
(check-sat) ; expected: unsat
(pop)

; The same shared secret and exchange bytes give the same password.
(push)
(assert (not (= (pw ss msg) (pw ss msg))))
(check-sat) ; expected: unsat
(pop)

; Under the stated collision-resistance assumption, a different exchange
; message gives a different password.
(push)
(assert (not (= msg tampered_msg)))
(assert (= (pw ss msg) (pw ss tampered_msg)))
(check-sat) ; expected: unsat
(pop)

; Rotation retains the old key for old encaps files.
(push)
(assert (not (= old_dk new_dk)))
(assert (not (= (ek_of old_dk) (ek_of new_dk))))
(assert (not (= (select2 (ek_of old_dk) new_dk old_dk)
                (some_dk old_dk))))
(check-sat) ; expected: unsat
(pop)

; A new encaps file selects the new current key.
(push)
(assert (not (= (select2 (ek_of new_dk) new_dk old_dk)
                (some_dk new_dk))))
(check-sat) ; expected: unsat
(pop)

; An unknown recipient key selects no key and therefore no password.
(push)
(assert (not (= unknown_ek (ek_of old_dk))))
(assert (not (= unknown_ek (ek_of new_dk))))
(assert (not (= (select2 unknown_ek new_dk old_dk) no_dk)))
(check-sat) ; expected: unsat
(pop)
