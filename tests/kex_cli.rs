//! The CLI flow: the password a `mlem encaps` pipes into
//! `scromble encrypt` is the very one `mlem decaps` pipes into
//! `scromble decrypt`, both through the scromble binary itself.
//!
//! DESIGN.md states the order as a security property ("`mlem decaps`
//! parses the encaps file, and checks its ML-DSA signature before
//! anything else"), and scromble's no-output-before-auth test makes the
//! same promise for the MAC. Nothing may reach the output sink before
//! that signature succeeds: a decryptor that streams the password out
//! and only checks the signature afterwards still exits nonzero, so a
//! test that merely asserts an error cannot see the difference. These
//! cases pin the ORDER instead: on any encaps file that must be
//! rejected, the output pipe stays empty.
//!
//! mlem's stdout is captured into a buffer first, so the no-output
//! promise is DIRECTLY assertable on the bytes: a pipeline that stops
//! streaming the password the moment anything rejects the file never
//! gets a nonempty capture.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PASSPHRASE: &str = "correct horse battery staple";

/// The scromble binary the pipeline runs through: Cargo sets
/// CARGO_BIN_EXE_scromble only for a workspace member, so here the tail
/// falls back to scromble's own release build. None means the tests
/// this suite needs scromble for are skipped (a sandbox without the
/// binary, which still runs from the local cargo test).
fn scromble_bin() -> Option<String> {
    option_env!("CARGO_BIN_EXE_scromble")
        .map(|s| s.to_string())
        .or_else(|| {
            let home = std::env::var("HOME").ok()?;
            let path = format!("{}/scromble/target/release/scromble", home);
            if Path::new(&path).exists() {
                Some(path)
            } else {
                None
            }
        })
}

/// Skip honestly, with the reason, instead of failing: the pipeline
/// suite is the scromble splices' backup check, and a sandbox without
/// the scromble binary cannot run it.
fn scrape_or_skip() -> Option<String> {
    match scromble_bin() {
        Some(bin) => Some(bin),
        None => {
            eprintln!("skipping: no scromble binary to splice through");
            None
        }
    }
}
const PW_LEN: usize = 256;
const PLAINTEXT: &str = "have your datums been scrombled?";

fn scratch_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("mlem-cli-{}-{}-{}", tag, std::process::id(), nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run the shipped `mlem` CLI with the passphrase on stdin, as
/// DESIGN.md shows, and pipe the password back as bytes.
fn run(mlem_dir: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mlem"))
        .env("MLEM_DIR", mlem_dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(bytes) = stdin_bytes {
        child.stdin.as_mut().unwrap().write_all(bytes).unwrap_or(());
    }
    child.wait_with_output().unwrap()
}

fn feed(cmd: &mut Command, stdin_bytes: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_bytes)
        .unwrap_or(());
    child.wait_with_output().unwrap()
}

/// The full intended pipeline: `mlem encaps ... | scromble encrypt ...`
/// then `mlem decaps ... | scromble decrypt ...`.
#[test]
fn full_pipeline_through_scromble() {
    let scromble = match scrape_or_skip() {
        Some(bin) => bin,
        None => return,
    };
    let dir = scratch_dir("pipeline");
    let demand = |a: &[&str]| run(&dir, a, Some(PASSPHRASE.as_bytes()));

    let out = demand(&["keygen", "alice"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let out = demand(&["keygen", "bob"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));

    // the plaintext scromble will encrypt
    fs::write(dir.join("plaintext.txt"), PLAINTEXT).unwrap();

    // alice imports bob's public key file, then imports it AGAIN:
    // self-imports were truncating the keyring copy to 0 bytes.
    let pub_file = dir.join("bob.pub");
    let out = demand(&["import", pub_file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let out = demand(&["import", pub_file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let keyring_copy = fs::read(&pub_file).unwrap();
    assert_eq!(keyring_copy.len(), 8787);

    // bob encapsulates a password addressed to alice, and scromble
    // encrypts with it: the keyring key the encaps was addressed to is
    // bob's, so alice decapsulates it with the matching key version.
    let enc_path = dir.join("message.encaps").to_str().unwrap().to_string();
    let encaps_args = [
        "encaps",
        "--identity",
        "bob",
        "alice",
        &enc_path,
        "--length",
        "256",
    ];
    let encaps = demand(&encaps_args);
    assert_eq!(encaps.status.code(), Some(0), "{}", stderr_of(&encaps));
    let password = encaps.stdout;
    assert_eq!(password.len(), PW_LEN);
    assert!(password.iter().all(|b| (0x20..=0x7e).contains(b)));

    let mut scromble_encrypt = Command::new(scromble.clone());
    scromble_encrypt
        .arg("encrypt")
        .arg(dir.join("plaintext.txt"));
    let enc = feed(&mut scromble_encrypt, &password);
    assert_eq!(enc.status.code(), Some(0), "{}", stderr_of(&enc));
    fs::write(dir.join("plaintext.enc"), &enc.stdout).unwrap();

    let decaps_args = [
        "decaps",
        "--identity",
        "alice",
        "bob",
        &enc_path,
        "--length",
        "256",
    ];
    let decaps_demand = demand(&decaps_args);
    assert_eq!(
        decaps_demand.status.code(),
        Some(0),
        "{}",
        stderr_of(&decaps_demand)
    );
    assert_eq!(decaps_demand.stdout, password);

    let mut scromble_decrypt = Command::new(scromble.clone());
    scromble_decrypt
        .arg("decrypt")
        .arg(dir.join("plaintext.enc"));
    let out = feed(&mut scromble_decrypt, &decaps_demand.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), PLAINTEXT);
}

/// Tampering any byte of an encaps file fails the signature check and
/// leaves the output pipe EMPTY: on a rejected file, nothing reaches
/// the output sink.
#[test]
fn tampered_encaps_file_outputs_nothing() {
    let dir = scratch_dir("tamper");
    let demand = |a: &[&str]| run(&dir, a, Some(PASSPHRASE.as_bytes()));

    let out = demand(&["keygen", "alice"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let out = demand(&["keygen", "bob"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));

    let enc_file = dir.join("message.encaps");
    let encaps_args = [
        "encaps",
        "--identity",
        "bob",
        "alice",
        enc_file.to_str().unwrap(),
        "--length",
        "256",
    ];
    let encaps = demand(&encaps_args);
    assert_eq!(encaps.status.code(), Some(0), "{}", stderr_of(&encaps));

    let honest = fs::read(&enc_file).unwrap();
    for flip_at in [0usize, 1024, 3000, 10000usize] {
        let mut tampered = honest.clone();
        tampered[flip_at] ^= 1;
        fs::write(&enc_file, &tampered).unwrap();

        let decaps_args = [
            "decaps",
            "--identity",
            "alice",
            "bob",
            enc_file.to_str().unwrap(),
            "--length",
            "256",
        ];
        let rejected = demand(&decaps_args);
        assert_ne!(
            rejected.status.code(),
            Some(0),
            "a tampered encaps file decrypted"
        );
        // The no-order promise: a decryptor that streams the password
        // out before the signature check would leave a nonempty pipe.
        assert!(
            rejected.stdout.is_empty(),
            "data reached the output sink before the signature check"
        );
    }
}

/// A mismatched sender name errors out instead of decrypting: the
/// sender it claims to be is what the keyring is checked against.
#[test]
fn mismatched_sender_name_outputs_nothing() {
    let dir = scratch_dir("mismatch");
    let demand = |a: &[&str]| run(&dir, a, Some(PASSPHRASE.as_bytes()));

    for a in ["alice", "bob"] {
        let out = demand(&["keygen", a]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    }

    let enc_file = dir.join("message.encaps");
    let encaps_args = [
        "encaps",
        "--identity",
        "bob",
        "alice",
        enc_file.to_str().unwrap(),
        "--length",
        "256",
    ];
    let encaps = demand(&encaps_args);
    assert_eq!(encaps.status.code(), Some(0), "{}", stderr_of(&encaps));

    // bob signs, but the user typed alice as the sender: the keyring's
    // alice.pub is not the key the signature verifies under.
    let decaps_args = [
        "decaps",
        "--identity",
        "alice",
        "alice",
        enc_file.to_str().unwrap(),
        "--length",
        "256",
    ];
    let rejected = demand(&decaps_args);
    assert_ne!(rejected.status.code(), Some(0));
    assert!(rejected.stdout.is_empty());
}

/// Rotation keeps old encaps files decapsulatable and new ones flowing:
/// the decapsulated password of a pre-rotation file is the very one the
/// sender derived.
#[test]
fn rotate_keeps_old_encaps_files_working() {
    let dir = scratch_dir("rotate");
    let out = run(&dir, &["keygen", "alice"], Some(PASSPHRASE.as_bytes()));
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let out = run(&dir, &["keygen", "bob"], Some(PASSPHRASE.as_bytes()));
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));

    let enc_path = dir.join("message.encaps").to_str().unwrap().to_string();
    let encaps_args = [
        "encaps",
        "--identity",
        "bob",
        "alice",
        &enc_path,
        "--length",
        "256",
    ];
    let encaps_before = run(&dir, &encaps_args, Some(PASSPHRASE.as_bytes()));
    assert_eq!(
        encaps_before.status.code(),
        Some(0),
        "{}",
        stderr_of(&encaps_before)
    );

    let out = run(&dir, &["rotate", "alice"], Some(PASSPHRASE.as_bytes()));
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));

    let before = run(
        &dir,
        &[
            "decaps",
            "--identity",
            "alice",
            "bob",
            &enc_path,
            "--length",
            "256",
        ],
        Some(PASSPHRASE.as_bytes()),
    );
    assert_eq!(before.status.code(), Some(0), "{}", stderr_of(&before));
    assert_eq!(before.stdout, encaps_before.stdout);

    // a post-rotation flow works with the new key version
    let enc2_path = dir.join("after.encaps").to_str().unwrap().to_string();
    let encaps_args_after = [
        "encaps",
        "--identity",
        "bob",
        "alice",
        &enc2_path,
        "--length",
        "256",
    ];
    let encaps_after = run(&dir, &encaps_args_after, Some(PASSPHRASE.as_bytes()));
    assert_eq!(
        encaps_after.status.code(),
        Some(0),
        "{}",
        stderr_of(&encaps_after)
    );
    let after = run(
        &dir,
        &[
            "decaps",
            "--identity",
            "alice",
            "bob",
            &enc2_path,
            "--length",
            "256",
        ],
        Some(PASSPHRASE.as_bytes()),
    );
    assert_eq!(after.status.code(), Some(0), "{}", stderr_of(&after));
    assert_eq!(after.stdout, encaps_after.stdout);
}

#[test]
fn hard_link_self_import_does_not_truncate() {
    let dir = scratch_dir("hard-link");
    let keyring = dir.join("keyring");
    let demand = |a: &[&str]| run(&keyring, a, Some(PASSPHRASE.as_bytes()));

    let out = demand(&["keygen", "bob"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));

    // A hard link has a different path but the same inode as the destination.
    let alias = dir.join("alias.pub");
    fs::hard_link(keyring.join("bob.pub"), &alias).unwrap();
    let out = demand(&["import", alias.to_str().unwrap(), "bob"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert_eq!(fs::metadata(keyring.join("bob.pub")).unwrap().len(), 8787);
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}
