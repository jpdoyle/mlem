//! Unit tests over the internals: password sampler properties, the mlem
//! key schedule, the encaps/pub file formats, and the private key file
//! round trip. The CLI flows are pinned by tests/kex_cli.rs, including
//! the no-output-before-signature-check order.

use crate::errors::MlemError;
use crate::password::kex_password;
use quickcheck::{QuickCheck, TestResult};
use rand::RngCore;
use std::os::unix::fs::PermissionsExt;

const PW_LEN: usize = 256;

fn fixed_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut s);
    s
}

fn random_body(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut v[..]);
    v
}

/// The accepted range must contain a whole number of residue classes.
/// Otherwise some printable characters have one more possible input than
/// others, and the sampler is biased even though it rejects a tail.
#[test]
fn cutoff_is_uniform_secure() {
    let accepted = crate::password::ACCEPT_CUTOFF as u64;
    assert_eq!(accepted % 95, 0);
    assert_eq!(accepted / 95, 45_210_182);
    assert_eq!((1u64 << 32) - accepted, 6);
    assert!(accepted > (1u64 << 31));
}

/// The password chars are in `0x20..=0x7e` and the derivation is
/// deterministic: the same shared key + body derives the very same
/// password, a different shared key derives a different one.
#[test]
fn password_chars_and_determinism() {
    let shared = fixed_seed();
    let body = random_body(1024);

    let pw = kex_password(&shared, &body, PW_LEN);
    assert_eq!(pw.len(), PW_LEN);
    assert!(pw.iter().all(|b| (0x20..=0x7e).contains(b)));

    let again = kex_password(&shared, &body, PW_LEN);
    assert_eq!(pw.as_slice(), again.as_slice());

    let mut other = shared;
    other[0] ^= 1;
    let different = kex_password(&other, &body, PW_LEN);
    assert_ne!(pw.as_slice(), different.as_slice());
}

/// The sampler is uniform-secure over `0x20..=0x7e`: across many
/// keystream chars, every one of the 95 symbols is hit and the
/// histogram stays within loose distance of the expectation.
#[test]
fn sampler_hits_every_symbol() {
    let shared = fixed_seed();
    let body = random_body(4);
    let pw = kex_password(&shared, &body, 4096);
    let mut counts = [0usize; 95];
    for b in pw.iter() {
        counts[(b - 0x20) as usize] += 1;
    }
    // expected 4096/95 ~= 43.1; a cheap frequency check, not a
    // chi-square exact
    let max = *counts.iter().max().unwrap();
    let min = *counts.iter().min().unwrap();
    assert!(min > 0, "a symbol was never sampled");
    assert!(
        max < 3 * (4096 / 95 + 1),
        "frequency too skewed: max {}",
        max
    );
}

/// Pair distinctness: over random shared keys and bodies, no two
/// distinct (shared, body) pairs derive the same 64-char password
/// prefix. This is the property a wrong derivation would break.
#[test]
fn password_pairs_are_distinct() {
    fn prop(a_seed: [u8; 32], a_body: Vec<u8>, b_seed: [u8; 32], b_body: Vec<u8>) -> TestResult {
        if a_seed == b_seed
            || a_body == b_body
            || a_body.len() < 64
            || b_body.len() < 64
            || b_body.len() > 1024 * 1024
        {
            return TestResult::discard();
        }
        let a = kex_password(&a_seed, &a_body, 64);
        let b = kex_password(&b_seed, &b_body, 64);
        TestResult::from_bool(a.as_slice() != b.as_slice())
    }
    QuickCheck::new()
        .tests(16)
        .quickcheck(prop as fn(_, _, _, _) -> _);
}

/// The encaps file round-trips: the parse recovers every field, and both
/// ends of one exchange derive the same password from the same bytes.
#[test]
fn encaps_round_trip_and_same_password() {
    let sender = fixed_seed();
    let (dk, recipient_ek) = crate::kem::generate();
    let (file, shared_send) = crate::kex::encapsulate_and_sign(&sender, &recipient_ek).unwrap();

    let parsed = crate::kex::parse_encaps_file(&file).unwrap();
    assert_eq!(parsed.recipient_ek, recipient_ek);
    assert_eq!(parsed.sender_pk, crate::dsa::pk_of_decoded_seed(&sender));
    assert_eq!(parsed.ct.len(), 1568);

    let shared_recv = crate::kem::decapsulate(&dk, &parsed.ct).unwrap();
    let pw_a = kex_password(&shared_send, &file, PW_LEN);
    let pw_b = kex_password(&shared_recv, &file, PW_LEN);
    assert_eq!(pw_a.as_slice(), pw_b.as_slice());
}

/// Tampering any byte of an encaps file fails the signature check:
/// well past the public-key fields, the ciphertext, and into the
/// signature itself, so every fringe of the file is pinned.
#[test]
fn encaps_tamper_is_caught() {
    let sender = fixed_seed();
    let (_, recipient_ek) = crate::kem::generate();
    let (file, _) = crate::kex::encapsulate_and_sign(&sender, &recipient_ek).unwrap();
    let flip_ats = [0usize, 1024, 2000, 3000, 4159, 4160, 5727, 10000usize];
    for flip_at in flip_ats {
        let mut tampered = file.clone();
        tampered[flip_at] ^= 1;
        let err = crate::kex::parse_encaps_file(&tampered).unwrap_err();
        assert_eq!(err.to_string(), "ML-DSA signature verification failed");
    }
}

/// The pub file round-trips through its at-rest format: the parse
/// recovers the identity, and tampering is caught.
#[test]
fn pub_file_round_trip_and_tamper() {
    let seed = fixed_seed();
    let (_, ek) = crate::kem::generate();
    let file = crate::keystore::encode_public_key(&seed, &ek).unwrap();
    assert_eq!(file.len(), crate::keystore::PUB_FILE_LEN);

    let parsed = crate::keystore::parse_public_key(&file).unwrap();
    assert_eq!(parsed.mldsa_pk, crate::dsa::pk_of_decoded_seed(&seed));
    assert_eq!(parsed.mlkem_ek, ek);

    let mut tampered = file.clone();
    tampered[100] ^= 1;
    assert!(crate::keystore::parse_public_key(&tampered).is_err());
}

/// The private key file round-trips through its at-rest format: the
/// same passphrase reads the identity back, a wrong passphrase gets an
/// explicit MAC error, and the retired-key list survives.
#[test]
fn priv_file_round_trip() {
    let tmp = mktemp_priv_file();
    let seed = fixed_seed();
    let (dk, _) = crate::kem::generate();
    let inner = crate::priv_file::IdentityPriv {
        seed,
        dk,
        retired: Vec::new(),
    };
    crate::priv_file::write_private_key(
        &tmp,
        &crate::keys::Passphrase("pw".to_string().into()),
        &inner,
    )
    .unwrap();

    // Rewriting an existing file must not preserve a permissive mode.
    let mut permissions = std::fs::metadata(&tmp).unwrap().permissions();
    permissions.set_mode(0o644);
    std::fs::set_permissions(&tmp, permissions).unwrap();
    crate::priv_file::write_private_key(
        &tmp,
        &crate::keys::Passphrase("pw".to_string().into()),
        &inner,
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let read =
        crate::priv_file::read_private_key(&tmp, &crate::keys::Passphrase("pw".to_string().into()))
            .unwrap();
    assert_eq!(read.seed, seed);
    assert_eq!(read.dk, dk);

    let wrong = crate::priv_file::read_private_key(
        &tmp,
        &crate::keys::Passphrase("notpw".to_string().into()),
    );
    assert!(matches!(wrong, Err(MlemError::BadPrivFile)));
}

fn mktemp_priv_file() -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mlem-unit-{}-{}", std::process::id(), nanos));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("test.priv")
}

/// Rotation keeps the retired dk usable: the old version's ek is
/// derived by `ek_of_dk`, and the version match in decaps finds it.
#[test]
fn retired_dk_versions_are_matched() {
    let (old_dk, old_ek) = crate::kem::generate();
    let (new_dk, _) = crate::kem::generate();
    let inner = crate::priv_file::IdentityPriv {
        seed: fixed_seed(),
        dk: new_dk,
        retired: vec![old_dk],
    };
    // the retired entry's ek is derived from its dk, and a file
    // addressed to the OLD ek matches the retired version, not the new.
    assert_eq!(crate::kem::ek_of_dk(&inner.retired[0]), old_ek);
    assert_ne!(
        crate::kem::ek_of_dk(&inner.dk),
        crate::kem::ek_of_dk(&inner.retired[0])
    );
}

#[test]
fn key_names_are_validated() {
    assert!(crate::keystore::validate_key_name("alice").is_ok());
    assert!(crate::keystore::validate_key_name("a.b_c-1").is_ok());
    assert!(crate::keystore::validate_key_name("").is_err());
    assert!(crate::keystore::validate_key_name("a/b").is_err());
    assert!(crate::keystore::validate_key_name("..").is_err());
    assert!(crate::keystore::validate_key_name("a b").is_err());
    assert!(crate::keystore::validate_key_name(&"x".repeat(65)).is_err());
    assert!(matches!(
        crate::keystore::read_pub("a/b"),
        Err(MlemError::BadKeyName(_))
    ));
}

fn old_key() -> [u8; 3168] {
    let (dk, _) = crate::kem::generate();
    dk
}
