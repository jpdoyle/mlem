use std::fmt;

pub(crate) enum MlemError {
    BadKeyName(String),
    IdentityRequired,
    UnknownIdentity(String),
    UnknownKeyVersion,
    BadSignature,
    BadFileLength { expected: usize, got: usize },
    BadPrivFile,
    MlDsaSign,
    KeyNameExists(String),
    SenderKeyMismatch,
    InvalidLength(u64),
    Rng(String),
    KeyDerivation(argon2::Error),
    Overflow,
    Io(std::io::Error),
}

impl fmt::Display for MlemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MlemError::BadKeyName(name) => {
                write!(
                    f,
                    "Invalid key name {:?}: key names are \
                           nonempty ASCII, at most {} bytes, limited to \
                           alphanumerics and `.`, `_`, `-`",
                    name,
                    crate::keystore::MAX_NAME_LEN
                )
            }
            MlemError::IdentityRequired => {
                write!(
                    f,
                    "No `--identity` was given and MLEM_IDENTITY is \
                           not set; one of the two is required"
                )
            }
            MlemError::UnknownIdentity(name) => {
                write!(f, "Keyring has no key named {}", name)
            }
            MlemError::UnknownKeyVersion => {
                write!(
                    f,
                    "The encaps file's encapsulation key matches no \
                           key version this identity has ever had; the \
                           sender aimed at a recipient key this keyring \
                           does not know"
                )
            }
            MlemError::BadSignature => {
                write!(f, "ML-DSA signature verification failed")
            }
            MlemError::BadFileLength { expected, got } => {
                write!(
                    f,
                    "File is {} bytes; a mlem file of this kind is \
                           exactly {} bytes and carries no header to keep \
                           it flexible",
                    got, expected
                )
            }
            MlemError::BadPrivFile => {
                write!(f, "Private key file has an invalid MAC or format")
            }
            MlemError::MlDsaSign => {
                write!(
                    f,
                    "ML-DSA signing failed: the context string \
                           exceeds the 255-byte limit"
                )
            }
            MlemError::KeyNameExists(name) => {
                write!(f, "Key {} already has a key in the keyring;                            refusing to silently destroy it", name)
            }
            MlemError::SenderKeyMismatch => {
                write!(
                    f,
                    "The encaps file's sender key does not match \
                           the keyring's .pub for the sender it claims to \
                           be"
                )
            }
            MlemError::InvalidLength(len) => {
                write!(
                    f,
                    "Invalid --length {}: must be at least 64 and \
                           at most 1 << 63",
                    len
                )
            }
            MlemError::Rng(e) => {
                write!(f, "Randomness failed: {}", e)
            }
            MlemError::KeyDerivation(e) => {
                write!(f, "Key derivation failed: {}", e)
            }
            MlemError::Overflow => {
                write!(f, "An integer overflow occurred")
            }
            MlemError::Io(e) => {
                write!(f, "I/O error: {}", e)
            }
        }
    }
}

impl std::error::Error for MlemError {}

impl fmt::Debug for MlemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (&self as &dyn fmt::Display).fmt(f)
    }
}
