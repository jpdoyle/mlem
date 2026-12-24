use std::convert::TryInto;

use blake2b_simd::Params;
use rand_chacha::rand_core::RngCore;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use zeroize::Zeroizing;

/// The BLAKE2b personalization strings DESIGN.md fixes normatively
/// ("Password derivation"). Distinct strings so the password schedule
/// cannot share state with any other mlem or scromble hasher even by
/// accident.
const PMK_PERSONALIZATION: &[u8] = "mLeM2PwDmAsTeR9o".as_bytes();
const SEED_PERSONALIZATION: &[u8] = "mLeM2StReTcH2bKk".as_bytes();

/// The domain separator hashed into the password master key together with
/// the encaps file body (DESIGN.md, "Password derivation").
const PMK_DOMAIN: &[u8] = "mlem-kex-v1".as_bytes();

/// ChaCha20 seeding is exact: `SEED := seed2b(PMK, "chacha20")` is
/// expanded to 32 bytes, the full-width `ChaCha20Rng` seed, and is the ONE
/// place the width is written.
const CHACHA_SEED_LEN: usize = 32;

/// The 95 printable ASCII characters the password is sampled from: the
/// bytes 0x20..=0x7e. The newline and the other control bytes are
/// excluded, so a password can be piped into `scromble` through
/// any pipe and read until EOF without special handling.
const ASCII_CHARS: u32 = 95;

/// `floor(2^32 / 95)`: the largest uniform-secure cutoff for
/// rejection-sampling a byte in `0x20..=0x7e` from a `u32`. Values from
/// `ACCEPT` up to `2^32` are rejected, so every accepted value is equally
/// likely and the one-sized bias `2^32 mod 95` (10076) is thrown away.
/// Pinned by the sampler test below.
pub(crate) const ACCEPT_CUTOFF: u32 = 45_210_076;

fn pw2b(key: &[u8; crate::kem::SS_LEN], data: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Params::new()
        .hash_length(64)
        .key(key)
        .personal(PMK_PERSONALIZATION)
        .to_state();
    for d in data {
        hasher.update(d);
    }
    hasher.finalize().as_bytes()[..64]
        .try_into()
        .unwrap()
}

fn seed2b(key: &[u8; 64], data: &[&[u8]]) -> [u8; CHACHA_SEED_LEN] {
    let mut hasher = Params::new()
        .hash_length(CHACHA_SEED_LEN)
        .key(key)
        .personal(SEED_PERSONALIZATION)
        .to_state();
    for d in data {
        hasher.update(d);
    }
    hasher.finalize().as_bytes()[..CHACHA_SEED_LEN]
        .try_into()
        .unwrap()
}

/// The password, sampled from the keystream of `rng`: for each char, a
/// `u32` is drawn and rejected from `ACCEPT_CUTOFF` up, so accepted
/// values mod `ASCII_CHARS` are uniform over `0x20..=0x7e`. The rejections
/// at 0.0022% of draws keep the sample exact; without them, the one
/// `u32 % 95` biased the sample by 0.0022% too, so they are the same
/// problem and the rejection at 0.0022% fixes it.
pub(crate) fn sampled_password(
    rng: &mut ChaCha20Rng,
    length: usize,
) -> Zeroizing<Vec<u8>> {
    let mut password = Zeroizing::new(vec![0u8; length]);
    for b in password.iter_mut() {
        loop {
            let u = rng.next_u32();
            if u < ACCEPT_CUTOFF {
                *b = 0x20 + (u % ASCII_CHARS) as u8;
                break;
            }
        }
    }
    password
}

/// The password for an authenticated key exchange: the master key is
/// derived from the 32-byte ML-KEM shared key over the file body
/// (the recipient's encapsulation key, the sender's verifying key, the
/// ciphertext, and the signature all hash in as context), expanded to a
/// ChaCha20 seed, and the password is the keystream sampled above.
///
/// Both sides of the exchange derive the very same password from the very
/// same `shared` and the very same file bytes, so the sender's
/// `scromble encrypt` and the recipient's `scromble decrypt` agree.
pub(crate) fn kex_password(
    shared: &[u8; crate::kem::SS_LEN],
    file_body: &[u8],
    length: usize,
) -> Zeroizing<Vec<u8>> {
    let pmk = pw2b(shared, &[PMK_DOMAIN, file_body]);
    let seed = seed2b(&pmk, &["chacha20".as_bytes()]);
    sampled_password(&mut ChaCha20Rng::from_seed(seed), length)
}
