use ml_kem::{
    EncodedSizeUser, KemCore, MlKem1024,
    kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey},
};
use rand::RngCore;
use zeroize::Zeroizing;

/// The ML-KEM-1024 sizes in bytes, pinned by the crate's own round-trip
/// tests and mirrored here so the fixed-size on-disk fields are typed
/// once. The decapsulation key and the encapsulation key/ciphertext have
/// the same size, which is the ONE place both sizes are written.
pub(crate) const DK_LEN: usize = 3168;
pub(crate) const CT_LEN: usize = 1568;
pub(crate) const SS_LEN: usize = 32;

type Dk = DecapsulationKey<ml_kem::MlKem1024Params>;
type Ek = EncapsulationKey<ml_kem::MlKem1024Params>;
type Ciphertext = ml_kem::Ciphertext<MlKem1024>;

fn decoded_dk(dk_bytes: &[u8; DK_LEN]) -> Dk {
    Dk::from_bytes(&ml_kem::array::Array::from(*dk_bytes))
}

fn decoded_ek(ek_bytes: &[u8; CT_LEN]) -> Ek {
    Ek::from_bytes(&ml_kem::array::Array::from(*ek_bytes))
}

/// Generate an ML-KEM-1024 (decapsulation key, encapsulation key) pair;
/// the decapsulation key is returned first, mirroring the crate's
/// `generate` so the surviving pair is (dk, ek).
pub(crate) fn generate() -> ([u8; DK_LEN], [u8; CT_LEN]) {
    let (dk, ek) = MlKem1024::generate(&mut rand::thread_rng());
    let mut dk_out = [0u8; DK_LEN];
    let mut ek_out = [0u8; CT_LEN];
    dk_out.copy_from_slice(&dk.as_bytes());
    ek_out.copy_from_slice(&ek.as_bytes());
    (dk_out, ek_out)
}

/// Encapsulate a fresh shared secret to `ek_bytes`. The shared secret is
/// the password master key's raw material and never gets written
/// anywhere; the ciphertext is the only copy that goes into the file.
pub(crate) fn encapsulate(
    ek_bytes: &[u8; CT_LEN],
) -> ([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>) {
    let (ct, shared) =
        decoded_ek(ek_bytes).encapsulate(&mut rand::thread_rng()).unwrap();
    let mut ct_out = [0u8; CT_LEN];
    let mut ss = Zeroizing::new([0u8; SS_LEN]);
    ct_out.copy_from_slice(&ct.as_slice());
    ss.copy_from_slice(&shared.as_slice());
    (ct_out, ss)
}

/// Decapsulate `ct_bytes` with decapsulation key `dk_bytes`. There is no
/// time-defined failure: the KEM's implicit rejection returns a
/// deterministically garbage shared key for a ciphertext created against
/// some other encapsulation key, and this Err is how it surfaces.
pub(crate) fn decapsulate(
    dk_bytes: &[u8; DK_LEN],
    ct_bytes: &[u8; CT_LEN],
) -> Result<Zeroizing<[u8; SS_LEN]>, ()> {
    let ct: Ciphertext = ml_kem::array::Array::from(*ct_bytes);
    let shared = decoded_dk(dk_bytes).decapsulate(&ct)?;
    let mut ss = Zeroizing::new([0u8; SS_LEN]);
    ss.copy_from_slice(&shared.as_slice());
    Ok(ss)
}

/// The ML-KEM-1024 encapsulation key paired with a decapsulation key.
/// Retired key versions keep only the dk in the private key file; their
/// ek is derived this way for the version match in `mlem decaps`.
pub(crate) fn ek_of_dk(dk_bytes: &[u8; DK_LEN]) -> [u8; CT_LEN] {
    let mut out = [0u8; CT_LEN];
    out.copy_from_slice(
        &decoded_dk(dk_bytes).encapsulation_key().as_bytes(),
    );
    out
}
