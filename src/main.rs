#![deny(warnings)]
#![allow(unused)]

#[cfg(test)]
extern crate quickcheck_macros;

mod chacha;
mod dsa;
mod errors;
mod kem;
mod kex;
mod keys;
mod keystore;
mod password;
mod priv_file;
#[cfg(test)]
mod tests;

use clap::{StructOpt, ValueEnum};
use clap_complete::{generate, generate_to, Shell};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use crate::errors::MlemError;
use crate::keys::Passphrase;
use crate::priv_file::IdentityPriv;

/// The default password length, in characters. 4 MiB of 95-symbol ASCII
/// is far wider than a pipe write window ~64KiB or an xtrace dump, so a
/// partial side-channel leak of the password bytes rarely captures more
/// than a sliver of the expansion (DESIGN.md, "Password size"): scromble
/// hashes the WHOLE password into its root key, so a truncated password
/// derives a different, useless key. `--length` is the override and
/// `DEFAULT_PW_LEN` is the ONE place the default is written.
pub(crate) const DEFAULT_PW_LEN: u64 = 1 << 22;

#[derive(Debug, clap::StructOpt)]
#[structopt(name = "mlem",
about = concat!(
"Post-quantum identities and authenticated key exchange\n\n",
"Feeds multi-megabyte passwords into `scromble`.\n",
"Algorithms: ml-kem-1024 (kem), ml-dsa-87 (signatures),\n",
"blake2b (kdf), chacha20 (password sampling), argon2 (private key files).
Run with `explain-design` for more details.\n\n",
)
)]
enum Command {
    /// Generate an identity: `<name>.pub` and `<name>.priv` in the
    /// keyring ($MLEM_DIR or ~/.mlem). The priv file is encrypted at
    /// rest with a scromble-style scheme; the passphrase is read from
    /// stdin (until newline or eof).
    Keygen {
        /// The key name (ASCII alphanumerics plus `.`, `_`, `-`)
        name: String,
    },

    /// Verify a public key file's signature and store it in the keyring
    /// under `name` (default: the file's base name minus its last
    /// extension).
    Import {
        /// The public key file to import
        #[structopt(parse(from_os_str))]
        file: PathBuf,

        /// The key name to store it under
        name: Option<String>,
    },

    /// Swap out the KEM key only, keeping the ML-DSA identity. The old
    /// decapsulation key is kept in the priv file as a retired version,
    /// so old encaps files can still be decapsulated. The passphrase is
    /// read from stdin (until newline or eof).
    Rotate {
        /// The key name to rotate
        name: String,
    },

    /// Encapsulate a shared secret to `recipient`'s public key,
    /// ML-DSA-sign the KEM ciphertext, write the encaps file, and output
    /// the password (a multi-megabyte ASCII string) to stdout.
    /// Use pattern:
    /// `mlem encaps <recipient> <encaps-file> | scromble encrypt ...`
    Encaps {
        /// The keyring name of the recipient's public key
        recipient: String,

        /// The encaps file to write (10355 bytes of noise)
        #[structopt(parse(from_os_str))]
        encaps_file: PathBuf,

        /// The keyring name of my own private key
        #[structopt(long)]
        identity: Option<String>,

        /// Password length in characters (default 4 MiB)
        #[structopt(long)]
        length: Option<u64>,
    },

    /// Verify `sender`'s ML-DSA signature over the encaps file,
    /// decapsulate the KEM ciphertext with the matching key version of
    /// my own identity, and output the very same password to stdout.
    /// Use pattern:
    /// `mlem decaps <sender> <encaps-file> | scromble decrypt ...`
    Decaps {
        /// The keyring name of the sender's public key
        sender: String,

        /// The encaps file to read
        #[structopt(parse(from_os_str))]
        encaps_file: PathBuf,

        /// The keyring name of my own private key
        #[structopt(long)]
        identity: Option<String>,

        /// Password length in characters (default 4 MiB)
        #[structopt(long)]
        length: Option<u64>,
    },

    /// Print the `mlem` DESIGN.md document.
    ExplainDesign,

    /// Generate a shell completion file.
    GenCompletion {
        /// Which shell to generate completions for (leave empty to list
        /// the available options)
        which_shell: Option<String>,

        /// Where to put the completions
        #[structopt(parse(from_os_str))]
        outdir: Option<PathBuf>,
    },
}

/// The private key passphrase, read via rpassword the same way scromble
/// reads its file xor: a hidden prompt on a tty, a plain read until
/// newline or EOF from a pipe. The passphrase flows in a different pipe
/// than any password the tool outputs, so the two never collide.
fn read_priv_passphrase() -> Result<Passphrase, MlemError> {
    let phrase = rpassword::read_password().map_err(MlemError::Io)?;
    Ok(Passphrase(phrase.into()))
}

/// The identity for the arms that use private key material:
/// `--identity` or MLEM_IDENTITY; one of the two is required. The name
/// is validated here, so a keyring name can never point at a path
/// outside the keyring.
fn identity_name(given: &Option<String>) -> Result<String, MlemError> {
    let from_env = || -> Result<String, MlemError> {
        match std::env::var("MLEM_IDENTITY") {
            Ok(name) => keystore::validate_key_name(&name).map(|()| name),
            Err(_) => Err(MlemError::IdentityRequired),
        }
    };
    match given {
        Some(name) => {
            keystore::validate_key_name(name)?;
            Ok(name.clone())
        }
        None => from_env(),
    }
}

/// The password length: DEFAULT_PW_LEN characters by default,
/// `--length` is the override, 64 the floor (DESIGN.md, "Password size").
fn password_length(given: &Option<u64>) -> Result<usize, MlemError> {
    match given {
        Some(len) if *len >= 64 && *len <= (1 << 63) => Ok(*len as usize),
        Some(len) => Err(MlemError::InvalidLength(*len)),
        None => Ok(DEFAULT_PW_LEN as usize),
    }
}

fn keygen(name: &str) -> Result<(), MlemError> {
    keystore::validate_key_name(name)?;
    let priv_path = keystore::priv_key_path(name);
    let pub_path = keystore::pub_key_path(name);
    // Refuse to silently destroy an existing identity: overwriting would
    // leave the user's contacts holding a public key nothing decrypts.
    if priv_path.exists() || pub_path.exists() {
        return Err(MlemError::KeyNameExists(name.to_string()));
    }

    let seed = crate::dsa::SigningSeed::generate().map_err(|e| MlemError::Rng(e.to_string()))?;
    let (dk, ek) = crate::kem::generate();
    let identity = IdentityPriv {
        seed: *seed.as_bytes(),
        dk,
        retired: Vec::new(),
    };

    fs::create_dir_all(keystore::keyring_dir()).map_err(MlemError::Io)?;
    let pass = read_priv_passphrase()?;

    priv_file::write_private_key(&priv_path, &pass, &identity)?;
    let pub_bytes = keystore::encode_public_key(seed.as_bytes(), &ek)?;
    fs::write(&pub_path, pub_bytes).map_err(MlemError::Io)?;

    eprintln!("wrote {} and {}", priv_path.display(), pub_path.display());
    Ok(())
}

fn same_file(file: &std::path::Path, dest: &std::path::Path) -> bool {
    if let (Ok(src), Ok(dst)) = (fs::canonicalize(file), fs::canonicalize(dest)) {
        if src == dst {
            return true;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(src), Ok(dst)) = (fs::metadata(file), fs::metadata(dest)) {
            return src.dev() == dst.dev() && src.ino() == dst.ino();
        }
    }

    false
}

fn import(file: &std::path::Path, name: Option<String>) -> Result<(), MlemError> {
    let raw = fs::read(file).map_err(MlemError::Io)?;
    // parse_public_key verifies the ML-DSA signature over the pair
    // before anything is used as key material, so an unchecked public
    // key file never reaches the keyring.
    keystore::parse_public_key(&raw)?;

    let name = match name {
        Some(name) => name,
        None => match file.file_stem().and_then(|s| s.to_str()) {
            Some(stem) => stem.to_string(),
            None => return Err(MlemError::BadKeyName(format!("{}", file.display()))),
        },
    };
    keystore::validate_key_name(&name)?;

    let dest = keystore::pub_key_path(&name);
    // Importing the keyring's own copy is a no-op: fs::copy onto
    // itself truncates the file to 0 bytes. Compare device/inode as well
    // as canonical paths so hard links are covered.
    if same_file(file, &dest) {
        return Ok(());
    }

    fs::create_dir_all(keystore::keyring_dir()).map_err(MlemError::Io)?;
    fs::copy(file, dest).map_err(MlemError::Io)?;
    eprintln!(
        "imported {} as {} in {}",
        file.display(),
        name,
        keystore::keyring_dir().display()
    );
    Ok(())
}

fn rotate(name: &str) -> Result<(), MlemError> {
    keystore::validate_key_name(name)?;
    let priv_path = keystore::priv_key_path(name);
    let pub_path = keystore::pub_key_path(name);
    fs::create_dir_all(keystore::keyring_dir()).map_err(MlemError::Io)?;

    // One passphrase read derives the root key twice: the file is
    // decrypted, the new KEM key is generated, and the same passphrase
    // re-encrypts the file with a fresh salt.
    let pass = read_priv_passphrase()?;
    let mut identity = priv_file::read_private_key(&priv_path, &pass)?;

    let (new_dk, new_ek) = crate::kem::generate();
    let old_dk = identity.dk;
    identity.retired.push(old_dk);
    identity.dk = new_dk;

    priv_file::write_private_key(&priv_path, &pass, &identity)?;
    let pub_bytes = keystore::encode_public_key(&identity.seed, &new_ek)?;
    fs::write(&pub_path, pub_bytes).map_err(MlemError::Io)?;

    eprintln!("rotated {} and {}", priv_path.display(), pub_path.display());
    Ok(())
}

/// Encapsulate + sign, write the encaps file, and pipe the password to
/// stdout; nothing except the password touches stdout, so
/// `mlem encaps ... | scromble encrypt ...` never mixes the two.
fn encaps(
    recipient: &str,
    encaps_file: &std::path::Path,
    identity: Option<String>,
    length: Option<u64>,
) -> Result<(), MlemError> {
    let me = identity_name(&identity)?;
    let pw_len = password_length(&length)?;
    let recipient_pub = keystore::read_pub(recipient)?;
    let pass = read_priv_passphrase()?;
    let my_priv = priv_file::read_private_key(&keystore::priv_key_path(&me), &pass)?;

    let (file_bytes, shared) =
        crate::kex::encapsulate_and_sign(&my_priv.seed, &recipient_pub.mlkem_ek)?;
    fs::write(encaps_file, &file_bytes).map_err(MlemError::Io)?;

    // The password is derived from the shared secret over the WHOLE
    // encaps file, so the two ends of the exchange agree byte for byte.
    let password = crate::password::kex_password(&shared, &file_bytes, pw_len);
    let stdout = std::io::stdout();
    {
        let mut out = stdout.lock();
        out.write_all(&password).map_err(MlemError::Io)?;
        out.flush().map_err(MlemError::Io)?;
    }
    Ok(())
}

/// Parse + verify the ML-DSA signature + check the claimed sender against
/// the keyring, find the key version the sender aimed at, decapsulate,
/// and pipe the same password to stdout.
fn decaps(
    sender: &str,
    encaps_file: &std::path::Path,
    identity: Option<String>,
    length: Option<u64>,
) -> Result<(), MlemError> {
    let me = identity_name(&identity)?;
    let pw_len = password_length(&length)?;
    let sender_pub = keystore::read_pub(sender)?;
    let file_bytes = fs::read(encaps_file).map_err(MlemError::Io)?;
    let parsed = crate::kex::parse_encaps_file(&file_bytes)?;

    // The signature binds the sender's key; this check binds the file's
    // key to the sender name the user believes it came from.
    if parsed.sender_pk != sender_pub.mldsa_pk {
        return Err(MlemError::SenderKeyMismatch);
    }

    let pass = read_priv_passphrase()?;
    let my_priv = priv_file::read_private_key(&keystore::priv_key_path(&me), &pass)?;

    // Find the key version the sender was addressing: the current dk or
    // a retired one whose ek matches the file's recipient ek. A mismatch
    // never silently produces a password; it errors out.
    let mut dk = &my_priv.dk;
    if parsed.recipient_ek == crate::kem::ek_of_dk(&my_priv.dk) {
        // the current key version
    } else {
        let mut matched = false;
        for dkr in my_priv.retired.iter() {
            if parsed.recipient_ek == crate::kem::ek_of_dk(dkr) {
                dk = dkr;
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(MlemError::UnknownKeyVersion);
        }
    }

    // An Err here is ML-KEM's implicit rejection: a wrong encapsulation
    // key. The signature bound the recipient key, so this can only fire
    // if the sender aimed at a key version this keyring does not hold.
    let shared =
        crate::kem::decapsulate(dk, &parsed.ct).map_err(|()| MlemError::UnknownKeyVersion)?;

    let password = crate::password::kex_password(&shared, &file_bytes, pw_len);
    let stdout = std::io::stdout();
    {
        let mut out = stdout.lock();
        out.write_all(&password).map_err(MlemError::Io)?;
        out.flush().map_err(MlemError::Io)?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Command::from_args();

    match &args {
        Command::ExplainDesign => {
            let design_str = include_str!("../DESIGN.md");
            print!("{design_str}");
            return Ok(());
        }

        Command::GenCompletion {
            which_shell: None, ..
        } => {
            for x in Shell::value_variants() {
                println!("{x}");
            }
            return Ok(());
        }

        Command::GenCompletion {
            which_shell: Some(shell),
            outdir,
        } => {
            let shell = Shell::from_str(shell.as_str(), true)?;
            match outdir {
                None => {
                    generate(shell, &mut Command::clap(), "mlem", &mut std::io::stdout());
                }
                Some(outdir) => {
                    generate_to(shell, &mut Command::clap(), "mlem", outdir)?;
                }
            }
            return Ok(());
        }

        _ => {}
    }

    // No catch-all arm: every declared subcommand is advertised by
    // `--help`, so a variant with no arm must be a compile error, not a
    // runtime panic. The passphrase is read inside the arms that need
    // one, so the subcommands that handle no private key material never
    // prompt for a secret.
    match args {
        Command::Keygen { name } => keygen(&name)?,
        Command::Import { file, name } => import(&file, name)?,
        Command::Rotate { name } => rotate(&name)?,
        Command::Encaps {
            recipient,
            encaps_file,
            identity,
            length,
        } => encaps(&recipient, &encaps_file, identity, length)?,
        Command::Decaps {
            sender,
            encaps_file,
            identity,
            length,
        } => decaps(&sender, &encaps_file, identity, length)?,
        Command::ExplainDesign => {}
        Command::GenCompletion { .. } => {}
    }
    Ok(())
}
