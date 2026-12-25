# Abstract formal model

`model.smt2` is a small SMT-LIB model of the parts of mlem that can be
checked without reproducing the post-quantum primitives. `check.py` runs
Z3 and requires one consistency result (`sat`) followed by ten `unsat`
results for negated properties.

## Run

From the project root, with Z3 supplied by Nix:

    nix shell nixpkgs#z3 -c python3 formal/check.py

The Python runner starts Z3 with a 256 MiB address-space limit, a 30
second CPU limit, and a 45 second wall-clock limit. It does not silently
skip the proof if Z3 is missing. Set `Z3` to use a particular executable.

## Properties

- The public-key and encapsulation file lengths and field offsets match
  the fixed layouts in `src/keystore.rs` and `src/kex.rs`.
- The password cutoff is `4_294_967_290`, is divisible by 95, gives
  `45_210_182` preimages per residue, and rejects exactly six `u32`
  values. This corresponds to `src/password.rs` and the sampler section
  of `DESIGN.md`.
- Ideal KEM correctness: decapsulation recovers the encapsulated shared
  secret, corresponding to `src/kem.rs`.
- A tampered message cannot produce output from an honest signature,
  corresponding to signature verification before output in `src/main.rs`.
- A sender name associated with a different verifying key produces no
  output, corresponding to the sender-key check in `src/main.rs`.
- The same abstract shared secret and exchange message give the same
  password, and distinct exchange messages give distinct passwords under
  the stated collision-resistance assumption.
- The two-version rotation lookup selects the old key for an old
  encapsulation key, the new key for a new one, and no key for an unknown
  one. This is the bounded case of the retired-key loop in `src/main.rs`.

## Assumptions and limits

The model does not prove the correctness of ML-DSA-87, ML-KEM-1024,
BLAKE2b, ChaCha20, Argon2, or the Rust implementations of those
primitives. In particular:

- Signatures are idealized as verifying an honest message and rejecting
  a different message. Real signature security is computational.
- `pw` is assumed injective. This is an abstract collision-resistance
  assumption, not a proof that BLAKE2b is injective.
- `ek_of` and the option constructors are assumed injective/distinct as
  needed by the rotation proof.
- `select2` models the current key plus one retired key. The Rust code
  generalizes this to an arbitrary retired-key list by iteration.
- Filesystem permissions, hard-link identity, Argon2 private-file
  encryption, and concrete random sampling are outside this model.

The independent correspondence review should check both the Rust code
and `DESIGN.md`; a proof about an idealized oracle is not a proof about
the corresponding primitive implementation.

## Verification

`nix shell nixpkgs#z3 -c python3 formal/check.py` completed with Z3
4.15.0. The consistency check returned `sat`; all 10 negated properties
returned `unsat`. The runner enforced the 256 MiB child memory limit.

## Independent correspondence review

A focused independent Pi audit (background task `bfcd02d2d`, exit 0)
reviewed the model and README against verified excerpts from the Rust
code and the desired properties in `DESIGN.md`. Its verdict was "good"
and "adequate for its stated scope." The report identified:

- Medium: KEM confidentiality has no abstract counterpart. The model
  proves ideal KEM correctness, but does not claim an IND-CCA proof.
- Low: `select2` proves the current-key plus one-retired-key case; the
  arbitrary-list generalization remains outside the proof.
- Low: sender binding uses verifying-key equality, matching the Rust
  comparison of encoded verifying keys. No additional `vk_of`
  injectivity axiom is needed for that specific property.
- Informational: the signature, password-injectivity, and primitive
  assumptions are explicit rather than hidden proof claims.

The model was not changed after this independent review.
