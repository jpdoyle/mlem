NOTE!!! this is AI-generated and not yet properly reviewed. Use at your own risk.
=================================================================================


`mlem`, a no-nonsense ml-kem key exchanger that feeds passwords to scromble
==========================================================================

Have you ever wanted to feed `scromble` a password that came from an
authenticated post-quantum key exchange?

Have you ever wanted that password to be several megabytes, so that a
side-channel leak of the password bytes as they flow through pipes
(dumped pipe buffers, strace, terminal scrollback) grows harder to turn
into anything decryptable?

Have you ever wanted to know who a cryptogram came from, not just that
it decrypted?

Have you ever wanted all the involved keys to be the max-size ML-DSA-87
and ML-KEM-1024, the same NIST category 5 that `scromble`'s ~256-bit
security level is aimed at?

I did all of these, so here we are.

Building
========

Running `nix develop --command cargo build --release` should work. The
executable will then be in `./target/release/mlem`. Everything else
(including the same `import-cargo-lock.nix` crates.io fetch fix
scromble uses) should be the same. Please file an issue if that doesn't
work!

Example usage
=============

Two identities, `alice` and `bob`:

    $ mlem keygen alice
    $ mlem keygen bob

This drops `<name>.pub` and `<name>.priv` into the keystore
(`$MLEM_DIR` or `~/.mlem`); the priv file is encrypted at rest with a
scromble-style scheme and the passphrase is read from stdin (until
newline or eof).

`bob` hands `bob.pub` to `alice`; alice imports it under the key name
she wants to call `bob`:

    $ echo correct-horse-battery-staple | mlem import bob.pub

Now `bob` sends `alice` a scromble-encrypted file whose password comes
from an authenticated key exchange with `alice`:

    $ echo correct-horse-battery-staple | \
      mlem encaps --identity bob alice message.encaps | \
      scromble encrypt mydata.txt >mydata.enc1

And `alice` verifies `bob`'s ML-DSA signature, decapsulates, and decrypts
with the very same password:

    $ echo correct-horse-battery-staple | \
      mlem decaps --identity alice bob message.encaps | \
      scromble decrypt mydata.enc1 >mydata.txt

What cryptography does this use?
================================

- ml-kem-1024 (FIPS-203 category 5) for the shared secret: 1568-byte
  encapsulation keys and ciphertexts, 3168-byte decapsulation keys.
- ml-dsa-87 (FIPS-204 category 5) for sender authentication: signatures
  cover every fixed-size field of the encaps file and every public key
  file, and the signing key is stored as the FIPS-204 32-byte seed.
- blake2b (HKDF-like expansion of the shared secret into the password
  master key, and the same Argon2/BLAKE2b/XChaCha20 private-key-at-rest
  scheme `scromble` uses, in mlem personalizations so the two schedules
  share no keys even by accident).
- chacha20 (`rand_chacha`'s `ChaCha20Rng`, rejection-sampling the 95
  printable ASCII characters) for the password itself.

For detailed information on the overall design, please see `DESIGN.md`
or run `mlem explain-design`.

What makes the password several megabytes?
==========================================

The shared secret is only 32 bytes; the expansion adds no entropy and is
not a defense against reading `mlem`'s whole process memory, the private
key file, or `scromble`'s -- any of those full reads is game over with
or without the expansion. What it IS for: the realistic side-channel
leaks of a piped password (pipe buffer dumps, trace output) capture a
PARTIAL window of the password, and `scromble` hashes the whole password
into its Argon2 root key. A password with any bytes missing derives a
different, useless key. 4 MiB by default (about 3.4 MiB of entropy); set
it with `--length`, larger is strictly better against partial leaks.

Is this reliable?
=================

I made this in a session and it hasn't been independently audited (yet).
It is built using RustCrypto's `ml-kem` and `ml-dsa` (FIPS 203/204),
reuses `scromble`'s proven key-at-rest machinery, and is simple enough
that there shouldn't be many subtle ways for it to be implemented
incorrectly. The known-answer tests pin the password sampler and the
file formats, and the CLI tests pin the no-output-before-signature order
the same way scromble's pin the no-output-before-MAC order. I am willing
to use it for my own needs, but as they say:

```
  THERE IS NO WARRANTY FOR THE PROGRAM, TO THE EXTENT PERMITTED BY
APPLICABLE LAW.  EXCEPT WHEN OTHERWISE STATED IN WRITING THE COPYRIGHT
HOLDERS AND/OR OTHER PARTIES PROVIDE THE PROGRAM "AS IS" WITHOUT WARRANTY
OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING, BUT NOT LIMITED TO,
THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
PURPOSE.  THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE PROGRAM
IS WITH YOU.  SHOULD THE PROGRAM PROVE DEFECTIVE, YOU ASSUME THE COST OF
ALL NECESSARY SERVICING, REPAIR OR CORRECTION.
```
