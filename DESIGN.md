Intended security properties
============================

- Sender authentication: An encaps file (or an imported public key file)
  carries an ML-DSA-87 signature over all of its fixed-size fields, and
  `mlem decaps` checks that the file's sender key is the one the keyring
  stores under the sender name the user typed.
    - This binds three things MLEM always wants bound together: who the
      encaps was signed by, which recipient key version it was addressed
      to, and which KEM ciphertext it carries. Any one of the three can
      be substituted only by someone who controls the sender's ML-DSA-87
      secret key (the signature covers all three, and the challenge over
      the sender key's public encoding is fixed by the signer's `tr`).
    - Substituting the whole (key, ciphertext, signature) triple gives a
      file that verifies under the substituter's own key, which never
      matches the keyring's `.pub` for the claimed sender -- the
      signature alone is not enough, the keyring lookup is what binds
      the identity to a name.
- Confidentiality to everyone but the recipient: The encaps file carries
  only the recipient's ML-KEM-1024 encapsulation key (public), the
  sender's ML-DSA-87 verifying key (public), the ML-KEM-1024 ciphertext,
  and the ML-DSA-87 signature. The derived password is written to stdout
  and to nothing else.
    - This is achieved by ML-KEM-1024: only the holder of the
      encapsulation key paired with the decapsulation key `mlem`
      addressed the ciphertext to can derive the shared secret.
    - A MITM who replaces the ciphertext with one they created themselves
      to the same recipient key cannot learn the recipient's password:
      their ciphertext gives a shared secret only its creator knows, and
      the substitution is caught by the ML-DSA signature.
- Indistinguishability from random noise (ie, IND$-CPA) for everything
  written to a file that gets sent somewhere: both sent file kinds are
  headerless and consist of fixed-size, position-fixed fields:
    - public key file: mldsa_pk || mlkem_ek || sig, 8787 bytes
    - encaps file:     recipient_ek || sender_pk || ct || sig, 10355
      bytes
    - The ML-KEM ciphertext and the ML-DSA signature are uniform-looking
      outputs of pseudorandom encodings. The two public keys are public
      to begin with. No length, version, or kind header exists, so a
      sent file is a fixed-size blob and the two kinds are the same size
      up to the recipient-ek field; other lengths are rejected with an
      explicit length-level error.
    - Unlike `scromble`, no meterial is meterially padded: the field
      sizes are fixed, so there is no length to hide.
- Partial-leak hardening for the password: The password fed into
  `scromble` is a multi-megabyte expansion of the shared secret.
    - This is the most honest-to-goodness side-channel defense in the
      design, and it defends against a specific problem: side-channel
      leakage of the password bytes as they flow through pipes (dumped
      pipe buffers, strace output, terminal scrollback). All of those
      leak PARTIAL windows of the password. `scromble` hashes the WHOLE
      password into its Argon2 root key, so a password missing any
      bytes derives a different, useless key: a partial leak gives an
      adversary nothing decryptable.
    - It does NOT add entropy: the shared secret is still the
      256 bits ML-KEM-1024 gives out, and the expansion is a
      one-way keystream in front of it. Someone who reads the ENTIRE
      password decrypts the same file. Someone who reads the entire
      process memory of `mlem` gets the shared secret and the private
      key file passphrase, and that is game over the same way it would
      be without the expansion.
    - Rationale for the size: 4 MiB by default, far wider than a pipe
      write window (~64KiB) or a tool buffer, so realistic leaks
      capture a sliver of the password. See [Password size](#password-size).

The core spec
=============

Notation
--------

`a||b` denotes the concatenation of byte sequences `a` and `b`.

`0^n` denotes the byte sequence consisting of `n` zero bytes.

`le_u32(x)` denotes the little-endian 4-byte encoding of a 32-bit `x`.

Notation names `mldsa_pk` (the ML-DSA-87 verifying key), `mlkem_ek`
(the ML-KEM-1024 encapsulation key), `mlkem_ct` (the ML-KEM-1024
ciphertext), `SS` (the 32-byte ML-KEM shared key), `SS'` (the ML-DSA-87
seed), `sig` (an ML-DSA-87 signature), and `sk` (the ML-DSA-87 signing key
reconstructed from `SS'`).

Parameter sets and security level
---------------------------------

`mlem` uses the maximum-size ML parameter sets, matching `scromble`'s
~256-bit security targeting (NIST category 5):

- ML-DSA-87 (FIPS-204 security category 5): seed 32 bytes, verifying key
  2592 bytes, signature 4627 bytes.
- ML-KEM-1024 (FIPS-203 security category 5): decapsulation key 3168
  bytes, encapsulation key and ciphertext 1568 bytes, shared key 32
  bytes.

Any smaller parameter set would be the weak link against a
`scromble`-targeting adversary, so there is no flag to downgrade.

The keystore
============

The keystore is a directory of public key files (`<name>.pub`) and
private key files (`<name>.priv`), `$MLEM_DIR` if that environment
variable is set, `~/.mlem` otherwise.

Key names are the ONLY user-facing way key files get spelled, so they
are validated: nonempty ASCII, at most 64 bytes, limited to
alphanumerics and `.`, `_`, `-`. A key name can never spell a path
outside the keystore.

The public key file
-------------------

A public key file is what an identity hands out. It is `8787` bytes:

    mldsa_pk || mlkem_ek || sig

constructed by signing with the identity's own key:

    sig := sig_dsa(SS', "mLeM-pUiBk3yFiL3", mldsa_pk||mlkem_ek)

where `sig_dsa(SS', ctx, M)` is ML-DSA-87 pure deterministic signing of
message `M` with context `ctx` under the signing key reconstructed from
seed `SS'`. The context strings are fixed-size domain separators
(kept under 255 bytes, the ML-DSA context limit). There is no magic or
version header: sent files must look like noise, so every field is
fixed-size and position-fixed, and any other length is a length-level
error.

`mlem import` verifies that signature and only then copies the file into
the keystore under `name`, so an unchecked public key file can never
reach the keystore. The stored name is what `mlem encaps` and
`mlem decaps` look keys up with.

The private key file
--------------------

The private key file holds an ML-DSA-87 seed and the current plus every
retired ML-KEM-1024 decapsulation key of one identity, encrypted at
rest. Its payload `PP` is

    le_u32(1)
    || SS'
    || DK
    || le_u32(n_retired)
    || DK_r   for each retired dk

and the file follows `scromble`'s own non-shared file format, with the
same Argon2 usage, the same BLAKE2b modes, and the same XChaCha20, in
mlem personalizations:

    SB    := 64 random bytes
    NB    := 64 random bytes
    NONCE := first 24 bytes of NB
    RK_i  := argon2i(  password, key2b(64, SB, "argon2i") )
    RK_id := argon2id( password, key2b(64, SB, "argon2id") )
    RK    := key2b(64, 0^64, "root"||RK_i||RK_id)
    HK    := key2b(64, RK, "hmac")
    EK    := key2b(32, RK, "encrypt")
    CC    := NB || xchacha20(EK, NONCE, PP)
    MB    := mac2b(HK, SB||CC)
    file  := SB || CC || MB

where `key2b(L, key, data)` runs BLAKE2b with personalization string
"mLeM2EnCrYpToRs", output length `L` bytes, key `key`, and data
`tag||chunks`; `mac2b(key, data)` runs BLAKE2b with personalization
string "mLeM2AuThEnTiCk", output length 64 bytes, and key `key`; and
the Argon2 modes are exactly `scromble`'s (argon2i with `M = 1<<14`,
`T = 1`, `P = 2`; argon2id with `M = 1<<13`, `T = 2`, `P = 2`; 64-byte
outputs), see scromble's DESIGN.md for the security considerations
behind that double-mode scheme. The personalizations differ from
scromble's so the two file kinds share no keys even by accident.

The file is written with mode 0600 (at create time, never world-readable
in between), and `mlem decaps`/`mlem encaps`/`mlem rotate` check the MAC
before anything is done with the ciphertext other than MAC checking.

The passphrase is read via rpassword: a hidden prompt on a tty, a plain
read until newline or eof from a pipe. One read derives the root key as
many times as the command needs; `mlem rotate` derives it twice (once to
decrypt, once to re-encrypt with a fresh salt) from a single read.

Retired keys and rotation
-------------------------

`mlem rotate` swaps out only the KEM key, keeping the ML-DSA identity:

    DK_retired := DK
    (DK, EK)   := ML-KEM-1024 keypair
    (public key file resynced with the same SS')

The old decapsulation keys are kept in the private key file so encaps
files created before the rotation can still be decapsulated. Which
version an encaps file belongs to is determined by the file's
`recipient_ek` (public, signature-bound): `mlem decaps` matches it
against `EK(DK)` for the current dk and every retired dk.

What this means for threats: an attacker who stole an OLD dk can still
derive the password of any encaps file addressed to that version. This
is inherent to retaining retired keys; the alternative (drop them) loses
pre-rotation encaps files, which is worse for this use pattern. `mlem
rotate` is the tool to run when a dk might be compromised, and the
retired dks it keeps are the reason it works at all.

The encaps file
---------------

An encaps file is `10355` bytes:

    recipient_ek || sender_pk || mlkem_ct || sig

constructed by the sender:

    (mlkem_ct, SS) := encapsulate(recipient_ek)
    msg            := recipient_ek || sender_pk || mlkem_ct
    sig            := sig_dsa(SS', "mLeM-EnCl-CsFiL3", msg)

The recipient key is bound by the exchange: the signature covers it, so
a ciphertext substituted by a third party fails the signature check
even when it decrypts.

Key exchange
============

Sender (`mlem encaps recipient encaps-file`):

- Read my own private key file, the recipient's public key file.
- Encapsulate a fresh SS to `recipient_ek`, sign the encaps message,
  and write the encaps file.
- Derive `password` from SS and the encaps file body (below).
- Output `password` to stdout; nothing else touches stdout.

Recipient (`mlem decaps sender encaps-file`):

- Read my own private key file, parse the encaps file, and check its
  ML-DSA signature (before anything else).
- Check `sender_pk == keyring's .pub[sender].mldsa_pk`. If not, error.
- Match `recipient_ek` against `EK(DK)` and `EK(DK_r)`. If none, error.
- `SS := decapsulate(DK, mlkem_ct)`.
- Derive `password` from SS and the encaps file body (below).
- Output `password` to stdout; nothing else touches stdout.

Password derivation
-------------------

The password master key:

    PMK  := pw2b(SS, "mlem-kex-v1"||encaps file body)

where `pw2b(key, data)` runs BLAKE2b with personalization string
"mLeM2PwDmAsTeR9o", output length 64 bytes, and key `key`, on `data`.
The WHOLE encaps file body hashes in: the recipient's encapsulation key,
the sender's verifying key, the ciphertext, and the signature are all
bound into the password, so the two ends of the exchange derive the very
same password from the very same bytes, and a password bound by one
exchange can never be reused by another.

The ChaCha20 seed and the password:

    SEED    := seed2b(PMK, "chacha20")
    password := ascii(PRNG(SEED), n)

where `seed2b(key, data)` runs BLAKE2b with personalization string
"mLeM2StReTcH2bKk", output length 32 bytes, and key `key`; `PRNG(S)` is
`rand_chacha`'s `ChaCha20Rng` via `from_seed(S)`; and `ascii(rng, n)`
fills exactly `n` bytes with rejection-sampled bytes of `0x20..=0x7e`
(the 95 printable ASCII characters, newline excluded so a piped
password survives every pipe):

    cutoff := floor(2^32 / 95) * 95 == 4294967290
    for each char:
        repeat: u := rng.next_u32()
        until:  u < cutoff
        char := 0x20 + (u mod 95)

The accepted range contains a whole number of residue classes, so every
accepted value is equally likely. The bias `2^32 mod 95` (6) is thrown
away by rejecting only the six values at the top of the `u32` range.

Password size
-------------

The default `n` is `1 << 22` (4 MiB of characters, about 3.4 MiB of
entropy since each of the 95 symbols carries log2(95) ~= 6.57 bits),
chosen with the same kind of $-scale arithmetic `scromble` uses for its
pad sizes:
a pipe write window is ~64KiB, an xtrace dump is as big as someone's
scrollback, and 4 MiB is 64x the pipe window and ~4x a big scrollback,
so a realistic side-channel leak of the password stream captures a
fraction of a percent of the expansion. `scromble` hashes the whole
password into Argon2, which is memory-hard over the WHOLE input, so a
truncated password derives a different, useless key. `--length` can set
`n` between 64 and `1 << 63`; larger is strictly better against partial
leaks and costs nothing but the pipe itself.

What this defense is NOT: it does not harden `mlem`'s own process
memory, the private key file, or `scromble`'s. A full read of any of
those is game over with or without the expansion.

How this feeds scromble
=======================

The intended use pattern:

    $ mlem keygen alice
    $ mlem keygen bob
    # alice sends bob her public key file; bob imports it as `alice`
    $ mlem import alice.mlem.pub
    # bob encapsulates a password to alice and encrypts with it
    $ mlem encaps alice message.encaps | scromble encrypt message.txt
    # alice verifies bob's signature, decapsulates, decrypts
    $ mlem decaps bob message.encaps | scromble decrypt message.enc1

Both ends derive the very same multi-megabyte password, `scromble`
turns it into its root key through Argon2, and the password itself
never sits in a file. ML-KEM gives both ends the shared key, so the
sender knows the password too; the confidentiality property is as
stated: confidential to everyone but the recipient, as far as anyone
who is not the sender.

Running the numbers
===================

On my machine, key derivation (ML-DSA-87 keygen is a KAT-cheap 32-byte
seed; ML-KEM-1024 keypair is the expensive one), encapsulation,
decapsulation, and signature verification all run in the milliseconds,
and the password expansion dominates nothing: 4 MiB of ChaCha20 keystream
is a fraction of a second. The private key file's Argon2 root key
derivation is the same ~0.1s `scromble` pays per file.

The keystore overhead is ~7.2KB per private key file plus ~3.2KB per
retired key version, and 8787 bytes per public key file.
