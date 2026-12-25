use crate::dsa::SEED_LEN;
use crate::errors::MlemError;
use crate::kem::DK_LEN;
use crate::keys::{Nonce, Passphrase, RootKey, Salt};
use rand::RngCore;
use std::convert::TryInto;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The private key file carries an encrypted identity: an ML-DSA-87 seed
/// and the current plus every retired ML-KEM-1024 decapsulation key. The
/// plaintext payload `PP` is
///
///     le_u32(PRIV_FORMAT_VERSION)
///     || SS
///     || DK
///     || le_u32(n_retired)
///     || DK_r   for each retired dk
///
/// where `SS` is the seed and `DK` (and `DK_r`) are decapsulation keys.
pub(crate) const PRIV_FORMAT_VERSION: u32 = 1;

/// A parsed private key identity: key material, parsed once per command
/// from the decrypted file. The expanded signing key is reconstructed per
/// use and never persisted.
pub(crate) struct IdentityPriv {
    pub(crate) seed: [u8; SEED_LEN],
    pub(crate) dk: [u8; DK_LEN],
    pub(crate) retired: Vec<[u8; DK_LEN]>,
}

fn read_u32(p: &[u8], off: usize) -> Result<u32, MlemError> {
    p[off..off + 4]
        .try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| MlemError::Overflow)
}

fn parse_priv_payload(payload: &[u8]) -> Result<IdentityPriv, MlemError> {
    let short = MlemError::BadPrivFile;

    if payload.len() < 4 + SEED_LEN + DK_LEN + 4 {
        return Err(short);
    }

    let mut offset = 0usize;

    if read_u32(payload, offset).map_err(|_| MlemError::BadPrivFile)? != PRIV_FORMAT_VERSION {
        return Err(short);
    }
    offset += 4;

    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&payload[offset..offset + SEED_LEN]);
    offset += SEED_LEN;

    let mut dk = [0u8; DK_LEN];
    dk.copy_from_slice(&payload[offset..offset + DK_LEN]);
    offset += DK_LEN;

    let n_retired = read_u32(payload, offset).map_err(|_| MlemError::BadPrivFile)?;
    offset += 4;

    let mut retired = Vec::new();
    for _ in 0..n_retired {
        if offset + DK_LEN > payload.len() {
            return Err(short);
        }
        let mut dkr = [0u8; DK_LEN];
        dkr.copy_from_slice(&payload[offset..offset + DK_LEN]);
        offset += DK_LEN;
        retired.push(dkr);
    }
    if offset != payload.len() {
        return Err(short);
    }

    Ok(IdentityPriv { seed, dk, retired })
}

/// Load the private key file at `path`, checking the MAC before anything
/// is done with the ciphertext other than MAC checking (DESIGN.md, "The
/// private key file": no data inconsistent with the MAC is parsed).
pub(crate) fn read_private_key(path: &Path, pass: &Passphrase) -> Result<IdentityPriv, MlemError> {
    let mut whole_file = Vec::new();
    {
        let mut file = File::open(path).map_err(MlemError::Io)?;
        file.read_to_end(&mut whole_file).map_err(MlemError::Io)?;
    }

    // The file is SB||CC||MB with overhead exactly 64 (SB) + 64 (NB) +
    // 64 (MB) bytes, so it is at least 64*3 bytes long, and CC must be
    // at least 64 bytes (the nonce block).
    if whole_file.len() < 64 * 3 {
        return Err(MlemError::BadPrivFile);
    }

    let mut salt_bytes = [0u8; 64];
    let mut mac_bytes = [0u8; 64];
    salt_bytes.copy_from_slice(&whole_file[..64]);
    mac_bytes.copy_from_slice(&whole_file[whole_file.len() - 64..]);
    let cc = &whole_file[64..whole_file.len() - 64];
    if cc.len() < 64 {
        return Err(MlemError::BadPrivFile);
    }
    let nonce_bytes: [u8; 24] = cc[..24].try_into().unwrap();
    let salt = Salt(salt_bytes);
    let root_key = RootKey::new(pass, &salt)?;

    // Calculate HK by HK := key2b(RK,"hmac") (see keys.rs), save the MAC
    // block as `mac_bytes`, and check that
    // mac_bytes == mac2b(HK,SB||CC). If either check fails, exit with an
    // error.
    let (_, mut hmac) = root_key.create_states(Nonce(nonce_bytes));
    hmac.update(&whole_file[..whole_file.len() - 64]);
    let the_mac: [u8; 64] = hmac.finalize().as_bytes()[..64].try_into().unwrap();
    if !bool::from(the_mac.ct_eq(&mac_bytes)) {
        return Err(MlemError::BadPrivFile);
    }

    // From this point on, all operations involving data read from the
    // file are checked against the MAC implicitly: the payload has been
    // MACd already and the decryption pass is linear, so the payload
    // that gets parsed has been certified.
    {
        // Calculate EK by EK := key2b(RK,"encrypt") and decrypt the
        // payload with EK and NONCE.
        let (mut cipher, _) = root_key.create_states(Nonce(nonce_bytes));
        let mut payload = Zeroizing::new(vec![0u8; cc.len() - 64]);
        payload.copy_from_slice(&cc[64..]);
        cipher
            .try_apply_keystream(&mut payload[..])
            .map_err(|_| MlemError::BadPrivFile)?;
        parse_priv_payload(&payload)
    }
}

/// Scromble-style write of the private key file at `path`: generate SB
/// and NB, calculate the root key from the passphrase and SB, calculate
/// HK and EK from the root key, generate the core ciphertext from this
/// data and the payload, calculate the MAC block MB from HK and SB||CC,
/// and output the file with mode 0600.
pub(crate) fn write_private_key(
    path: &Path,
    pass: &Passphrase,
    to_write: &IdentityPriv,
) -> Result<(), MlemError> {
    // Encode the payload.
    let mut payload = Zeroizing::new(Vec::<u8>::new());
    payload.extend_from_slice(&PRIV_FORMAT_VERSION.to_le_bytes());
    payload.extend_from_slice(&to_write.seed);
    payload.extend_from_slice(&to_write.dk);
    payload.extend_from_slice(&(to_write.retired.len() as u32).to_le_bytes());
    for dkr in to_write.retired.iter() {
        payload.extend_from_slice(dkr);
    }

    // Generate SB and NB: one 64-byte NB block whose first 24 bytes are
    // the nonce, mirroring scromble's NB handling.
    let mut salt_bytes = [0u8; 64];
    let mut nb_bytes = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    rand::thread_rng().fill_bytes(&mut nb_bytes);
    let nonce_bytes: [u8; 24] = nb_bytes[..24].try_into().unwrap();

    // Calculate the root key from the passphrase and SB, then HK and EK.
    let root_key = RootKey::new(pass, &Salt(salt_bytes))?;
    let (mut cipher, mut hmac) = root_key.create_states(Nonce(nonce_bytes));

    // Generate the core ciphertext CC from this data and the payload:
    // CC is the NB block followed by the encrypted payload, so the
    // keystream is applied to the payload in place and the encrypted
    // bytes copied into CC.
    let mut cc = Vec::new();
    cc.extend_from_slice(&nb_bytes);
    cipher
        .try_apply_keystream(&mut payload[..])
        .map_err(|_| MlemError::BadPrivFile)?;
    cc.extend_from_slice(payload.as_slice());

    // Calculate the MAC block MB from HK and SB||CC.
    hmac.update(&salt_bytes);
    hmac.update(&cc);
    let mut mac = [0u8; 64];
    mac.copy_from_slice(hmac.finalize().as_bytes());

    // Output the file with mode 0600. The 0600 mode is fixed: a private
    // key file readable by others is the whole design point lost.
    {
        // Do not truncate until the permissions have been fixed. The
        // open-time mode covers new files; set_permissions also covers
        // existing files whose mode may have been changed externally.
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(MlemError::Io)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(MlemError::Io)?;
        file.set_len(0).map_err(MlemError::Io)?;

        let mut file_bytes: Vec<u8> = Vec::new();
        file_bytes.extend_from_slice(&salt_bytes);
        file_bytes.extend_from_slice(&cc);
        file_bytes.extend_from_slice(&mac);
        file.write_all(&file_bytes).map_err(MlemError::Io)?;
    }

    // The payload copy has been encrypted into CC and MACd over; scrub
    // the working copies that remain in memory.
    drop(hmac);
    drop(cipher);
    drop(payload);

    Ok(())
}
