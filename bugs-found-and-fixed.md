# Bugs found and fixed

## 1. Password sampler used an invalid rejection cutoff

- Location: `src/password.rs`, `DESIGN.md`.
- Finding: `ACCEPT_CUTOFF` was `45_210_076`, but
  `floor(2^32 / 95)` is `45_210_182`. The accepted range also had length
  `45_210_076 mod 95 = 51`, so it did not contain equal numbers of each
  residue class. About 98.947% of random draws were rejected, making
  password generation needlessly slow as well as biased.
- Fix: derive the cutoff as the largest multiple of 95 in the `u32`
  range. The accepted range now has `4_294_967_290` values, exactly
  `45_210_182 * 95` values, and only the six highest `u32` values are
  rejected. Updated the normative design and strengthened the regression
  test to check the actual constant and its arithmetic.
- Compatibility: correcting the sampler changes the password bytes
  produced by the fixed version. Both endpoints must use the same
  version; encaps files made by the unfixed version should be regenerated.

## 2. Public-key lookup accepted path-like key names

- Location: `src/keystore.rs`.
- Finding: `read_pub` formatted a name directly into a path without
  calling `validate_key_name`. A recipient such as `../outside` could
  therefore read outside the keyring, despite the key-name invariant in
  `DESIGN.md`. A Nix-shell reproduction showed that this name was
  accepted before the fix.
- Fix: validate every name at the lookup boundary. This covers both
  `encaps` recipient lookups and `decaps` sender lookups. Added a
  regression assertion for an invalid path-like name.

## 3. Hard-link self-import truncated a public key

- Location: `src/main.rs`.
- Finding: the self-import check compared only canonical pathnames. A
  hard link has a different pathname but the same inode, so `fs::copy`
  could truncate the source and destination to zero bytes. The
  reproduction changed an 8787-byte public key to 0 bytes while import
  still returned success.
- Fix: compare canonical paths and, on Unix, device/inode identity before
  copying. Added `hard_link_self_import_does_not_truncate` to the CLI
  regression suite.

## 4. Private-key rewrites did not enforce mode 0600

- Location: `src/priv_file.rs`.
- Finding: `OpenOptions::mode(0o600)` applies only when creating a file.
  Rotating or rewriting an existing `0644` private key left it `0644`,
  contrary to the private-key permission guarantee. The Nix reproduction
  confirmed the mode remained `0644`.
- Fix: open without truncating, set the permissions to exactly `0600`,
  and only then truncate and write. This also avoids destroying the old
  contents if setting permissions fails. Extended the private-file test
  to rewrite a `0644` file and check the resulting mode.

## 5. Security-focused CLI tests were skipped unnecessarily

- Location: `tests/kex_cli.rs`.
- Finding: the tamper, sender-mismatch, and rotation tests returned early
  when the optional `scromble` binary was absent, even though those tests
  do not use `scromble`. A sandbox could therefore skip important
  security coverage without any failure.
- Fix: removed those unnecessary skip guards. Only the test that actually
  splices through `scromble` retains the optional-binary skip.

## 6. Test cleanup and lint warning

- Removed `src/tests_head.tmp`, an uncompiled stale duplicate containing
  the old incorrect cutoff.
- Replaced explicit counter loops in the ChaCha known-answer tests with
  enumerated iteration. This fixes the `clippy::explicit_counter_loop`
  warning under the crate's `deny(warnings)` setting without changing
  test behavior.

## Verification

- The new regressions failed on the unfixed code for the cutoff, key-name
  validation, and private-file mode. The hard-link truncation was also
  reproduced directly.
- `nix develop /home/joe/mlem -c zsh -c 'cargo test --all-targets'`
  passed after the fixes: 16 unit tests and 5 CLI tests.
- `nix develop /home/joe/mlem -c zsh -c 'cargo fmt -- --check && cargo
  clippy --all-targets -- -D warnings'` passed after the lint cleanup.
- `nix build /home/joe/mlem#default` completed with exit 0 on the final
  source.
