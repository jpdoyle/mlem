# pi-notes: mlem

Goal: a post-quantum key exchanger (`mlem`) that feeds multi-megabyte ASCII
passwords into `scromble`, following scromble's style/AGPL license.

Design decisions made (recorded for review):
- Parameter sets: ML-DSA-87 and ML-KEM-1024 (max size, NIST level 5 /
  256-bit-ish targeting per scromble).
- Keyring dir: `$MLEM_DIR` (default `~/.mlem`), files `<name>.pub` and
  `<name>.priv`.
- Private key file: encrypted at rest with a scromble-style scheme
  (argon2i+argon2id blended root key, blake2b key2b, XChaCha20, blake2b
  HMAC). Passphrase read via `rpassword::read_password` (hidden prompt on a
  tty, plain read from a pipe) -- same pattern as scromble.
- ML-DSA signing key stored as the FIPS-204 seed (32 bytes); the expanded
  key is reconstructed per use.
- Public key file and encaps file are HEADERLESS, fixed-size, position-fixed
  field sequences so sent files look like fixed-length blobs:
  - pub file: mldsa_pk(2592) || mlkem_ek(1568) || sig(4627) = 8787 bytes
  - encaps file: sender_mldsa_pk(2592) || mlkem_ct(1568) || sig(4627) = 8787
  Both are ML-DSA-87-signed (`sign_deterministic(M, ctx)`,
  `verify_with_context(M, ctx, sig)`) with ctx domain separators
  ("mLeM-pUiB" / "mLeM-EnCl-Cs" style, kept <= 255 bytes).
- Password derivation (both sides identical): SS = 32-byte ML-KEM shared
  key; PMK = blake2b(key=SS, personal="mLeM2PwD...", data=domain-sep||encaps
  body); SEED = blake2b(key=PMK, personal="mLeM2StRe...", data="chacha20");
  password = ChaCha20Rng::from_seed(SEED) rejection-sampling ASCII printable
  0x20..0x7E (95 chars, ACCEPT = floor(2^32/95) = 45210076). Default length
  4 MiB (1<<22), `--length` flag. NOTATION: password defends against
  PARTIAL leakage specifically (argon2 can't derive a key from truncated
  input); the expansion adds no entropy (SS is still 256 bits); full
  leakage = game over; documented honestly in DESIGN.md.
- CLI: `mlem keygen <name>`, `mlem import <file> [name]`,
  `mlem rotate <name>`,
  `mlem encaps <recipient> <encaps-file> --identity <me>`,
  `mlem decaps <sender> <encaps-file> --identity <me>`,
  explain-design, gen-completion. `--identity` defaults from MLEM_IDENTITY.
- Rotation keeps retired (mlkem pk, dk) pairs in the priv file so old
  encaps files still decapsulate; decaps maps the encaps file's signed pk
  to the matching dk version.
- KEM decaps has implicit rejection (no explicit failure); auth confirmation
  is: ML-DSA signature over the ct + (the scromble HMAC check downstream).

State:
- [x] scaffold (flake, license, Cargo.toml) committed
- [ ] modules + CLI working
- [ ] tests
- [ ] DESIGN.md + README.md

Gotchas:
- cargo is only on PATH inside `nix develop --command ...`.
- crates.io api curl is blocked from here; cargo fetch works.
- ml-dsa 0.1.3 API: SigningKey::<MlDsa87>::from_seed(&Seed) /
  to_seed(); sign_deterministic(M, ctx) -> Result<Signature>;
  VerifyingKey::decode(&enc) / encode(); verify_with_context(M, ctx, sig)
  -> bool; Signature::encode()/decode() (4627 bytes).
- ml-kem 0.2.3 API: MlKem1024::generate(&mut rng) -> (dk, ek);
  ek.encapsulate(&mut rng) -> Result<(ct, k)>; dk.decapsulate(&ct)
  -> Result<k, ()>; EncodedSizeUser as_bytes()/from_bytes(); zeroize
  feature must be enabled explicitly (not default).
