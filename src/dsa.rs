use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature as MlDsaSignature, SigningKey,
    VerifyingKey,
};
use rand::RngCore;
use zeroize::Zeroizing;

/// The ML-DSA-87 sizes in bytes, pinned by the crate's own assertion
/// tests and mirrored here so the fixed-size on-disk fields are typed
/// once. The seed is the FIPS-204 private key representation.
pub(crate) const SEED_LEN: usize = 32;
pub(crate) const PK_LEN: usize = 2592;
pub(crate) const SIG_LEN: usize = 4627;

/// Reconstruct the expanded signing key from the seed. The seed IS the
/// private key: ml-dsa's `KeyGen_internal` derives both the private key
/// components and the implicit-rejection value z from it
/// deterministically.
fn signing_key_of(seed_bytes: &[u8; SEED_LEN]) -> SigningKey<MlDsa87> {
    SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed_bytes))
}

/// An ML-DSA-87 seed that scrubs itself on drop: the expanded signing
/// key is reconstructed per use and never persisted.
pub(crate) struct SigningSeed(Zeroizing<[u8; SEED_LEN]>);

impl SigningSeed {
    pub(crate) fn generate() -> Result<Self, rand::Error> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        rand::thread_rng().fill_bytes(&mut seed[..]);
        Ok(SigningSeed(seed))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }
}

/// A parsed ML-DSA-87 verifying key.
pub(crate) fn verifying_key(pk_bytes: &[u8; PK_LEN]) -> VerifyingKey<MlDsa87> {
    VerifyingKey::<MlDsa87>::decode(&EncodedVerifyingKey::<MlDsa87>::from(*pk_bytes))
}

/// Sign `msg` with context `ctx` (ml-dsa pure deterministic signing).
/// The Err return is impossible for a context under the 255-byte limit;
/// a failing rejection sampling loop panics in ml-dsa rather than
/// erroring.
pub(crate) fn sign(
    seed_bytes: &[u8; SEED_LEN],
    msg: &[u8],
    ctx: &[u8],
) -> Result<[u8; SIG_LEN], ml_dsa::signature::Error> {
    let signing = signing_key_of(seed_bytes);
    let sig = signing.expanded_key().sign_deterministic(msg, ctx)?;
    let mut out = [0u8; SIG_LEN];
    out.copy_from_slice(&sig.encode());
    Ok(out)
}

/// Check an ML-DSA-87 signature over `msg` with context `ctx`. Returns
/// false (not an error) for a malformed signature encoding or an invalid
/// signature: the caller turns the false into an error.
pub(crate) fn verify(
    pk_bytes: &[u8; PK_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8; SIG_LEN],
) -> bool {
    let sig =
        match MlDsaSignature::<MlDsa87>::decode(&EncodedSignature::<MlDsa87>::from(*sig_bytes)) {
            Some(sig) => sig,
            None => return false,
        };
    verifying_key(pk_bytes).verify_with_context(msg, ctx, &sig)
}

/// The ML-DSA-87 verifying key derived from a seed, used by
/// `keygen`/`rotate` to write the pub file without exporting the
/// expanded key.
pub(crate) fn pk_of_decoded_seed(seed_bytes: &[u8; SEED_LEN]) -> [u8; PK_LEN] {
    let mut out = [0u8; PK_LEN];
    out.copy_from_slice(
        &signing_key_of(seed_bytes)
            .expanded_key()
            .verifying_key()
            .encode(),
    );
    out
}
