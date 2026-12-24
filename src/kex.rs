use crate::dsa::{PK_LEN, SEED_LEN, SIG_LEN};
use crate::errors::MlemError;
use crate::kem::{CT_LEN, SS_LEN};
use std::convert::TryInto;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The two domain separators hashed into the ML-DSA context field of each
/// mlem file kind (DESIGN.md, "The public key file" and "The encaps
/// file"). Kept short <= 255 bytes, the ML-DSA context limit, and pinned
/// here so one spelling feeds every fringe.
pub(crate) const PUB_FILE_CTX: &[u8] = "mLeM-pUiBk3yFiL3".as_bytes();
pub(crate) const ENCAPS_FILE_CTX: &[u8] = "mLeM-EnCl-CsFiL3".as_bytes();

/// The `mlem import` message: `key2b`-style, the public key pair is
/// signed over `mldsa_pk||mlkem_ek`.
pub(crate) fn pub_file_msg(
    mldsa_pk: &[u8; PK_LEN],
    mlkem_ek: &[u8; CT_LEN],
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(mldsa_pk);
    msg.extend_from_slice(mlkem_ek);
    msg
}

/// The encaps file body, hashed into the password master key and signed
/// over: the recipient's encapsulation key, the sender's verifying key,
/// and the KEM ciphertext are all bound by the exchange.
fn encaps_msg(
    recipient_ek: &[u8; CT_LEN],
    sender_pk: &[u8; PK_LEN],
    ct: &[u8; CT_LEN],
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(recipient_ek);
    msg.extend_from_slice(sender_pk);
    msg.extend_from_slice(ct);
    msg
}

/// A parsed encaps file. All fields are fixed-size, position-fixed, and
/// the signature binds them together.
pub(crate) struct EncapsFile {
    pub(crate) recipient_ek: [u8; CT_LEN],
    pub(crate) sender_pk: [u8; PK_LEN],
    pub(crate) ct: [u8; CT_LEN],
}

pub(crate) const ENCAPS_FILE_LEN: usize = CT_LEN + PK_LEN + CT_LEN + SIG_LEN;

/// Parse an encaps file from its fixed-size encoding, checking the
/// ML-DSA signature over the body before anything else. Returns None
/// silently never: a file of the wrong length gets an explicit
/// length-level error, and an invalid signature gets an error.
pub(crate) fn parse_encaps_file(
    file: &[u8],
) -> Result<EncapsFile, MlemError> {
    if file.len() != ENCAPS_FILE_LEN {
        return Err(MlemError::BadFileLength {
            expected: ENCAPS_FILE_LEN,
            got: file.len(),
        });
    }
    let recipient_ek: [u8; CT_LEN] = file[..CT_LEN].try_into().unwrap();
    let sender_pk: [u8; PK_LEN] =
        file[CT_LEN..CT_LEN + PK_LEN].try_into().unwrap();
    let ct: [u8; CT_LEN] =
        file[CT_LEN + PK_LEN..CT_LEN + PK_LEN + CT_LEN]
            .try_into()
            .unwrap();
    let sig: [u8; SIG_LEN] =
        file[CT_LEN + PK_LEN + CT_LEN..].try_into().unwrap();
    if !crate::dsa::verify(
        &sender_pk,
        &encaps_msg(&recipient_ek, &sender_pk, &ct),
        ENCAPS_FILE_CTX,
        &sig,
    ) {
        return Err(MlemError::BadSignature);
    }
    Ok(EncapsFile {
        recipient_ek,
        sender_pk,
        ct,
    })
}

/// The sender's credentials for `mlem encaps`: the sender's own seed (the
/// signing key) and the recipient's encapsulation key aimed at. The
/// recipient pk is bound by the exchange even though decapsulation
/// recovers it from the file, not from a keyring store.
pub(crate) fn encapsulate_and_sign(
    seed_bytes: &[u8; SEED_LEN],
    recipient_ek: &[u8; CT_LEN],
) -> Result<(Vec<u8>, Zeroizing<[u8; SS_LEN]>), MlemError> {
    let sender_pk = crate::dsa::pk_of_decoded_seed(seed_bytes);
    let (ct, shared) = crate::kem::encapsulate(recipient_ek);
    let msg = encaps_msg(recipient_ek, &sender_pk, &ct);
    // Err is impossible for a constant-short ctx
    let sig = crate::dsa::sign(seed_bytes, &msg, ENCAPS_FILE_CTX)
        .map_err(|_| MlemError::MlDsaSign)?;
    let mut file = Vec::new();
    file.extend_from_slice(recipient_ek);
    file.extend_from_slice(&sender_pk);
    file.extend_from_slice(&ct);
    file.extend_from_slice(&sig);
    Ok((file, shared))
}
