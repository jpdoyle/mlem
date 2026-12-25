use crate::dsa::{PK_LEN, SEED_LEN, SIG_LEN};
use crate::errors::MlemError;
use crate::kem::CT_LEN;
use std::convert::TryInto;
use std::fs;
use std::path::PathBuf;

/// The keyring: a directory of public key files (one per identity, named
/// `<name>.pub`) and private key files (`<name>.priv`). It is
/// `$MLEM_DIR` if that environment variable is set, `~/.mlem` otherwise.
pub(crate) fn keyring_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("MLEM_DIR") {
        return PathBuf::from(dir);
    }
    match std::env::var("HOME") {
        Ok(home) => PathBuf::from(home).join(".mlem"),
        Err(_) => PathBuf::from(".mlem"),
    }
}

/// A key name: nonempty ASCII, at most 64 bytes, limited to
/// alphanumerics and `.`, `_`, `-`. Path separators are not key-name
/// bytes, so a name can never point the keyring at a path outside it.
pub(crate) const MAX_NAME_LEN: usize = 64;

pub(crate) fn validate_key_name(name: &str) -> Result<(), MlemError> {
    // `.` and `..` spell no path outside the keyring (joining a suffix
    // keeps them inside), but they make odd filenames and no name a
    // person would type, so they are rejected outright.
    let ok = name != "."
        && name != ".."
        && !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(MlemError::BadKeyName(name.to_string()))
    }
}

/// A parsed public key file: an ML-DSA-87 verifying key and the
/// ML-KEM-1024 encapsulation key it signs over.
#[derive(Clone, Copy)]
pub(crate) struct IdentityPub {
    pub(crate) mldsa_pk: [u8; PK_LEN],
    pub(crate) mlkem_ek: [u8; CT_LEN],
}

/// The two mlem file kinds, both headerless fixed-size field sequences
/// (DESIGN.md, "The public key file" and "The encaps file"):
///
///     pub file      = mldsa_pk || mlkem_ek || sig            = 8787
///     encaps file   = recipient_ek || sender_pk || ct || sig = 10355
pub(crate) const PUB_FILE_LEN: usize = PK_LEN + CT_LEN + SIG_LEN;

/// Parse a public key file from its 8787-byte encoding, checking its
/// ML-DSA signature over the key pair before anything is used (DESIGN.md:
/// no data inconsistent with the signature is used for key material).
pub(crate) fn parse_public_key(file: &[u8]) -> Result<IdentityPub, MlemError> {
    verify_file_len(file, PUB_FILE_LEN)?;
    let mldsa_pk: [u8; PK_LEN] = file[..PK_LEN].try_into().unwrap();
    let mlkem_ek: [u8; CT_LEN] = file[PK_LEN..PK_LEN + CT_LEN].try_into().unwrap();
    let sig: [u8; SIG_LEN] = file[PK_LEN + CT_LEN..].try_into().unwrap();
    if !crate::dsa::verify(
        &mldsa_pk,
        &file[..PK_LEN + CT_LEN],
        crate::kex::PUB_FILE_CTX,
        &sig,
    ) {
        return Err(MlemError::BadSignature);
    }
    Ok(IdentityPub { mldsa_pk, mlkem_ek })
}

/// Encode a public key file: `mldsa_pk||mlkem_ek||sig` created from the
/// identity's own signing key, so the file is self-describing and
/// signature-literal.
pub(crate) fn encode_public_key(
    seed_bytes: &[u8; SEED_LEN],
    mlkem_ek: &[u8; CT_LEN],
) -> Result<Vec<u8>, MlemError> {
    let pk = crate::dsa::pk_of_decoded_seed(seed_bytes);
    let msg = crate::kex::pub_file_msg(&pk, mlkem_ek);
    let sig = crate::dsa::sign(seed_bytes, &msg, crate::kex::PUB_FILE_CTX)
        .map_err(|_| MlemError::MlDsaSign)?;
    let mut out = Vec::new();
    out.extend_from_slice(&pk);
    out.extend_from_slice(mlkem_ek);
    out.extend_from_slice(&sig);
    Ok(out)
}

/// Write the key files: `<name>.priv` (mode 0600, see
/// crate::priv_file::write_private_key), `<name>.pub` (mode 0644).
pub(crate) fn pub_key_path(name: &str) -> PathBuf {
    keyring_dir().join(format!("{}.pub", name))
}

pub(crate) fn priv_key_path(name: &str) -> PathBuf {
    keyring_dir().join(format!("{}.priv", name))
}

pub(crate) fn read_pub(name: &str) -> Result<IdentityPub, MlemError> {
    validate_key_name(name)?;
    let file = fs::read(pub_key_path(name)).map_err(MlemError::Io)?;
    parse_public_key(&file)
}

/// Refuse a file whose length differs from the fixed-size encoding: a
/// mlem file carries no header to keep it flexible, so the kinds are
/// never mistaken for one another.
fn verify_file_len(file: &[u8], expected: usize) -> Result<(), MlemError> {
    if file.len() == expected {
        Ok(())
    } else {
        Err(MlemError::BadFileLength {
            expected,
            got: file.len(),
        })
    }
}
