//! Post-quantum signing suites and pay-to-public-key-hash addresses.
//!
//! The legacy variants use the original Round 3 Dilithium and SPHINCS+ schemes.
//! The standardized variants use ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
//! Their wire identifiers are distinct: a legacy signature is never interpreted
//! as a standardized one.

use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

macro_rules! generate_legacy_dilithium {
    ($module:ident) => {{
        let (pk, sk) = pqcrypto_dilithium::$module::keypair();
        (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
    }};
}

macro_rules! generate_legacy_sphincs {
    ($module:ident) => {{
        let (pk, sk) = pqcrypto_sphincsplus::$module::keypair();
        (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
    }};
}

macro_rules! sign_legacy_dilithium {
    ($module:ident, $secret:expr, $message:expr) => {{
        let key = pqcrypto_dilithium::$module::SecretKey::from_bytes($secret)
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(pqcrypto_dilithium::$module::detached_sign($message, &key)
            .as_bytes()
            .to_vec())
    }};
}

macro_rules! sign_legacy_sphincs {
    ($module:ident, $secret:expr, $message:expr) => {{
        let key = pqcrypto_sphincsplus::$module::SecretKey::from_bytes($secret)
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(pqcrypto_sphincsplus::$module::detached_sign($message, &key)
            .as_bytes()
            .to_vec())
    }};
}

macro_rules! verify_legacy_dilithium {
    ($module:ident, $public:expr, $message:expr, $signature:expr) => {{
        let key = pqcrypto_dilithium::$module::PublicKey::from_bytes($public)
            .map_err(|_| CryptoError::InvalidSignature)?;
        let sig = pqcrypto_dilithium::$module::DetachedSignature::from_bytes($signature)
            .map_err(|_| CryptoError::InvalidSignature)?;
        pqcrypto_dilithium::$module::verify_detached_signature(&sig, $message, &key)
            .map_err(|_| CryptoError::InvalidSignature)
    }};
}

macro_rules! verify_legacy_sphincs {
    ($module:ident, $public:expr, $message:expr, $signature:expr) => {{
        let key = pqcrypto_sphincsplus::$module::PublicKey::from_bytes($public)
            .map_err(|_| CryptoError::InvalidSignature)?;
        let sig = pqcrypto_sphincsplus::$module::DetachedSignature::from_bytes($signature)
            .map_err(|_| CryptoError::InvalidSignature)?;
        pqcrypto_sphincsplus::$module::verify_detached_signature(&sig, $message, &key)
            .map_err(|_| CryptoError::InvalidSignature)
    }};
}

macro_rules! standard_keypair {
    ($type:ident) => {{
        let keypair = $type::generate(&mut OsRng).map_err(operation_error)?;
        (
            keypair.public_key().bytes,
            keypair.secret_key().bytes.clone(),
        )
    }};
}

macro_rules! standard_sign {
    ($type:ident, $secret:expr, $message:expr) => {
        $type::from_secret_key_bytes($secret)
            .map_err(operation_error)?
            .sign_deterministic($message)
            .map_err(operation_error)?
    };
}

macro_rules! standard_verify {
    ($type:ident, $key:expr, $message:expr, $signature:expr) => {
        $type::verify($key, $message, $signature)
    };
}

/// A 32-byte hash used by addresses, transactions, blocks, and Merkle trees.
pub type Hash = [u8; 32];

/// Supported legacy and NIST-standardized post-quantum signature algorithms.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Hash, Serialize)]
pub enum SignatureSuite {
    /// Original CRYSTALS-Dilithium level 2 (Round 3).
    Dilithium2,
    /// Original CRYSTALS-Dilithium level 3 (Round 3).
    Dilithium3,
    /// Original CRYSTALS-Dilithium level 5 (Round 3).
    Dilithium5,
    /// Original SPHINCS+ SHA2-128f-simple.
    SphincsSha2_128f,
    /// Original SPHINCS+ SHA2-128s-simple.
    SphincsSha2_128s,
    /// Original SPHINCS+ SHA2-192f-simple.
    SphincsSha2_192f,
    /// Original SPHINCS+ SHA2-192s-simple.
    SphincsSha2_192s,
    /// Original SPHINCS+ SHA2-256f-simple.
    SphincsSha2_256f,
    /// Original SPHINCS+ SHA2-256s-simple.
    SphincsSha2_256s,
    /// Original SPHINCS+ SHAKE-128f-simple.
    SphincsShake128f,
    /// Original SPHINCS+ SHAKE-128s-simple.
    SphincsShake128s,
    /// Original SPHINCS+ SHAKE-192f-simple.
    SphincsShake192f,
    /// Original SPHINCS+ SHAKE-192s-simple.
    SphincsShake192s,
    /// Original SPHINCS+ SHAKE-256f-simple.
    SphincsShake256f,
    /// Original SPHINCS+ SHAKE-256s-simple.
    SphincsShake256s,
    /// ML-DSA-44, standardized by NIST FIPS 204.
    MlDsa44,
    /// ML-DSA-65, standardized by NIST FIPS 204.
    MlDsa65,
    /// ML-DSA-87, standardized by NIST FIPS 204.
    MlDsa87,
    /// SLH-DSA-SHA2-128f, standardized by NIST FIPS 205.
    SlhDsaSha2_128f,
    /// SLH-DSA-SHA2-128s, standardized by NIST FIPS 205.
    SlhDsaSha2_128s,
    /// SLH-DSA-SHA2-192f, standardized by NIST FIPS 205.
    SlhDsaSha2_192f,
    /// SLH-DSA-SHA2-192s, standardized by NIST FIPS 205.
    SlhDsaSha2_192s,
    /// SLH-DSA-SHA2-256f, standardized by NIST FIPS 205.
    SlhDsaSha2_256f,
    /// SLH-DSA-SHA2-256s, standardized by NIST FIPS 205.
    SlhDsaSha2_256s,
    /// SLH-DSA-SHAKE-128f, standardized by NIST FIPS 205.
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-128s, standardized by NIST FIPS 205.
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-192f, standardized by NIST FIPS 205.
    SlhDsaShake192f,
    /// SLH-DSA-SHAKE-192s, standardized by NIST FIPS 205.
    SlhDsaShake192s,
    /// SLH-DSA-SHAKE-256f, standardized by NIST FIPS 205.
    SlhDsaShake256f,
    /// SLH-DSA-SHAKE-256s, standardized by NIST FIPS 205.
    SlhDsaShake256s,
}

impl SignatureSuite {
    /// Whether this suite is standardized by NIST for the production testnet.
    pub const fn is_standardized(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaSha2_128f
                | Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_192f
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_256f
                | Self::SlhDsaSha2_256s
                | Self::SlhDsaShake128f
                | Self::SlhDsaShake128s
                | Self::SlhDsaShake192f
                | Self::SlhDsaShake192s
                | Self::SlhDsaShake256f
                | Self::SlhDsaShake256s
        )
    }

    /// Returns this suite's stable one-byte wire identifier.
    pub const fn wire_id(self) -> u8 {
        match self {
            Self::Dilithium2 => 1,
            Self::Dilithium3 => 2,
            Self::Dilithium5 => 3,
            Self::SphincsSha2_128f => 4,
            Self::SphincsSha2_128s => 5,
            Self::SphincsSha2_192f => 6,
            Self::SphincsSha2_192s => 7,
            Self::SphincsSha2_256f => 8,
            Self::SphincsSha2_256s => 9,
            Self::SphincsShake128f => 10,
            Self::SphincsShake128s => 11,
            Self::SphincsShake192f => 12,
            Self::SphincsShake192s => 13,
            Self::SphincsShake256f => 14,
            Self::SphincsShake256s => 15,
            Self::MlDsa44 => 32,
            Self::MlDsa65 => 33,
            Self::MlDsa87 => 34,
            Self::SlhDsaSha2_128f => 35,
            Self::SlhDsaSha2_128s => 36,
            Self::SlhDsaSha2_192f => 37,
            Self::SlhDsaSha2_192s => 38,
            Self::SlhDsaSha2_256f => 39,
            Self::SlhDsaSha2_256s => 40,
            Self::SlhDsaShake128f => 41,
            Self::SlhDsaShake128s => 42,
            Self::SlhDsaShake192f => 43,
            Self::SlhDsaShake192s => 44,
            Self::SlhDsaShake256f => 45,
            Self::SlhDsaShake256s => 46,
        }
    }

    /// Parses a stable wire identifier.
    pub const fn from_wire_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => Self::Dilithium2,
            2 => Self::Dilithium3,
            3 => Self::Dilithium5,
            4 => Self::SphincsSha2_128f,
            5 => Self::SphincsSha2_128s,
            6 => Self::SphincsSha2_192f,
            7 => Self::SphincsSha2_192s,
            8 => Self::SphincsSha2_256f,
            9 => Self::SphincsSha2_256s,
            10 => Self::SphincsShake128f,
            11 => Self::SphincsShake128s,
            12 => Self::SphincsShake192f,
            13 => Self::SphincsShake192s,
            14 => Self::SphincsShake256f,
            15 => Self::SphincsShake256s,
            32 => Self::MlDsa44,
            33 => Self::MlDsa65,
            34 => Self::MlDsa87,
            35 => Self::SlhDsaSha2_128f,
            36 => Self::SlhDsaSha2_128s,
            37 => Self::SlhDsaSha2_192f,
            38 => Self::SlhDsaSha2_192s,
            39 => Self::SlhDsaSha2_256f,
            40 => Self::SlhDsaSha2_256s,
            41 => Self::SlhDsaShake128f,
            42 => Self::SlhDsaShake128s,
            43 => Self::SlhDsaShake192f,
            44 => Self::SlhDsaShake192s,
            45 => Self::SlhDsaShake256f,
            46 => Self::SlhDsaShake256s,
            _ => return None,
        })
    }

    fn standardized_algorithm(self) -> Option<pqc_sig::types::SigAlgorithm> {
        use pqc_sig::types::SigAlgorithm as A;
        Some(match self {
            Self::MlDsa44 => A::MlDsa44,
            Self::MlDsa65 => A::MlDsa65,
            Self::MlDsa87 => A::MlDsa87,
            Self::SlhDsaSha2_128f => A::SlhDsaSha2_128f,
            Self::SlhDsaSha2_128s => A::SlhDsaSha2_128s,
            Self::SlhDsaSha2_192f => A::SlhDsaSha2_192f,
            Self::SlhDsaSha2_192s => A::SlhDsaSha2_192s,
            Self::SlhDsaSha2_256f => A::SlhDsaSha2_256f,
            Self::SlhDsaSha2_256s => A::SlhDsaSha2_256s,
            Self::SlhDsaShake128f => A::SlhDsaShake128f,
            Self::SlhDsaShake128s => A::SlhDsaShake128s,
            Self::SlhDsaShake192f => A::SlhDsaShake192f,
            Self::SlhDsaShake192s => A::SlhDsaShake192s,
            Self::SlhDsaShake256f => A::SlhDsaShake256f,
            Self::SlhDsaShake256s => A::SlhDsaShake256s,
            _ => return None,
        })
    }
}

/// Address committed to a signature suite and a hash of its public key.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Hash, Serialize)]
pub struct Address {
    /// Algorithm that must be used to spend outputs sent to this address.
    pub suite: SignatureSuite,
    /// Domain-separated BLAKE3 hash of the signing public key.
    pub public_key_hash: Hash,
}

impl Address {
    /// Creates an address for the given suite and public key.
    pub fn from_public_key(suite: SignatureSuite, public_key: &[u8]) -> Self {
        Self {
            suite,
            public_key_hash: public_key_hash(suite, public_key),
        }
    }
}

/// A generated PQ keypair. Secret key bytes are zeroized when dropped.
pub struct KeyPair {
    suite: SignatureSuite,
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("suite", &self.suite)
            .field("public_key_bytes", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// Generates a keypair using the operating system's cryptographic RNG.
    pub fn generate(suite: SignatureSuite) -> Result<Self, CryptoError> {
        let (public_key, secret_key) = match suite {
            SignatureSuite::Dilithium2 => generate_legacy_dilithium!(dilithium2),
            SignatureSuite::Dilithium3 => generate_legacy_dilithium!(dilithium3),
            SignatureSuite::Dilithium5 => generate_legacy_dilithium!(dilithium5),
            SignatureSuite::SphincsSha2_128f => generate_legacy_sphincs!(sphincssha2128fsimple),
            SignatureSuite::SphincsSha2_128s => generate_legacy_sphincs!(sphincssha2128ssimple),
            SignatureSuite::SphincsSha2_192f => generate_legacy_sphincs!(sphincssha2192fsimple),
            SignatureSuite::SphincsSha2_192s => generate_legacy_sphincs!(sphincssha2192ssimple),
            SignatureSuite::SphincsSha2_256f => generate_legacy_sphincs!(sphincssha2256fsimple),
            SignatureSuite::SphincsSha2_256s => generate_legacy_sphincs!(sphincssha2256ssimple),
            SignatureSuite::SphincsShake128f => generate_legacy_sphincs!(sphincsshake128fsimple),
            SignatureSuite::SphincsShake128s => generate_legacy_sphincs!(sphincsshake128ssimple),
            SignatureSuite::SphincsShake192f => generate_legacy_sphincs!(sphincsshake192fsimple),
            SignatureSuite::SphincsShake192s => generate_legacy_sphincs!(sphincsshake192ssimple),
            SignatureSuite::SphincsShake256f => generate_legacy_sphincs!(sphincsshake256fsimple),
            SignatureSuite::SphincsShake256s => generate_legacy_sphincs!(sphincsshake256ssimple),
            _ => generate_standardized(suite)?,
        };
        Ok(Self {
            suite,
            public_key,
            secret_key: Zeroizing::new(secret_key),
        })
    }

    /// Restores a keypair from raw key bytes and rejects mismatched key material.
    ///
    /// Callers are responsible for securely loading `secret_key` and protecting
    /// any copies they retain.
    pub fn from_parts(
        suite: SignatureSuite,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        let secret_key = Zeroizing::new(secret_key);
        let proof = sign(suite, &secret_key, b"pq-pow-blockchain/key-check/v1")?;
        verify(
            suite,
            &public_key,
            b"pq-pow-blockchain/key-check/v1",
            &proof,
        )?;
        Ok(Self {
            suite,
            public_key,
            secret_key,
        })
    }

    /// Returns this keypair's signature suite.
    pub const fn suite(&self) -> SignatureSuite {
        self.suite
    }

    /// Returns the public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Exports the private key bytes for a wallet to persist securely.
    pub fn secret_key_bytes(&self) -> &[u8] {
        &self.secret_key
    }

    /// Returns this keypair's pay-to-PQ-public-key-hash address.
    pub fn address(&self) -> Address {
        Address::from_public_key(self.suite, &self.public_key)
    }

    /// Signs a message with the keypair's suite.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        sign(self.suite, &self.secret_key, message)
    }
}

/// Cryptographic backend errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Key generation or signing failed.
    #[error("post-quantum operation failed: {0}")]
    Operation(String),
    /// A provided key or signature was malformed or did not verify.
    #[error("invalid post-quantum key or signature")]
    InvalidSignature,
}

/// Checks a signature using the named suite and public key.
pub fn verify(
    suite: SignatureSuite,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    match suite {
        SignatureSuite::Dilithium2 => {
            verify_legacy_dilithium!(dilithium2, public_key, message, signature)
        }
        SignatureSuite::Dilithium3 => {
            verify_legacy_dilithium!(dilithium3, public_key, message, signature)
        }
        SignatureSuite::Dilithium5 => {
            verify_legacy_dilithium!(dilithium5, public_key, message, signature)
        }
        SignatureSuite::SphincsSha2_128f => {
            verify_legacy_sphincs!(sphincssha2128fsimple, public_key, message, signature)
        }
        SignatureSuite::SphincsSha2_128s => {
            verify_legacy_sphincs!(sphincssha2128ssimple, public_key, message, signature)
        }
        SignatureSuite::SphincsSha2_192f => {
            verify_legacy_sphincs!(sphincssha2192fsimple, public_key, message, signature)
        }
        SignatureSuite::SphincsSha2_192s => {
            verify_legacy_sphincs!(sphincssha2192ssimple, public_key, message, signature)
        }
        SignatureSuite::SphincsSha2_256f => {
            verify_legacy_sphincs!(sphincssha2256fsimple, public_key, message, signature)
        }
        SignatureSuite::SphincsSha2_256s => {
            verify_legacy_sphincs!(sphincssha2256ssimple, public_key, message, signature)
        }
        SignatureSuite::SphincsShake128f => {
            verify_legacy_sphincs!(sphincsshake128fsimple, public_key, message, signature)
        }
        SignatureSuite::SphincsShake128s => {
            verify_legacy_sphincs!(sphincsshake128ssimple, public_key, message, signature)
        }
        SignatureSuite::SphincsShake192f => {
            verify_legacy_sphincs!(sphincsshake192fsimple, public_key, message, signature)
        }
        SignatureSuite::SphincsShake192s => {
            verify_legacy_sphincs!(sphincsshake192ssimple, public_key, message, signature)
        }
        SignatureSuite::SphincsShake256f => {
            verify_legacy_sphincs!(sphincsshake256fsimple, public_key, message, signature)
        }
        SignatureSuite::SphincsShake256s => {
            verify_legacy_sphincs!(sphincsshake256ssimple, public_key, message, signature)
        }
        _ => verify_standardized(suite, public_key, message, signature),
    }
}

fn public_key_hash(suite: SignatureSuite, public_key: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pq-pow-blockchain/address/v1");
    hasher.update(&[suite.wire_id()]);
    hasher.update(&(public_key.len() as u64).to_le_bytes());
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

fn generate_standardized(suite: SignatureSuite) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    use pqc_sig::fips204::{MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair};
    use pqc_sig::fips205::*;

    let (public_key, secret_key) = match suite {
        SignatureSuite::MlDsa44 => {
            let keypair = MlDsa44Keypair::generate(&mut OsRng).map_err(operation_error)?;
            (
                keypair.public_key().bytes,
                keypair.secret_key().bytes.clone(),
            )
        }
        SignatureSuite::MlDsa65 => {
            let keypair = MlDsa65Keypair::generate(&mut OsRng).map_err(operation_error)?;
            (
                keypair.public_key().bytes,
                keypair.secret_key().bytes.clone(),
            )
        }
        SignatureSuite::MlDsa87 => {
            let keypair = MlDsa87Keypair::generate(&mut OsRng).map_err(operation_error)?;
            (
                keypair.public_key().bytes,
                keypair.secret_key().bytes.clone(),
            )
        }
        SignatureSuite::SlhDsaSha2_128f => standard_keypair!(SlhDsaSha2_128fKeypair),
        SignatureSuite::SlhDsaSha2_128s => standard_keypair!(SlhDsaSha2_128sKeypair),
        SignatureSuite::SlhDsaSha2_192f => standard_keypair!(SlhDsaSha2_192fKeypair),
        SignatureSuite::SlhDsaSha2_192s => standard_keypair!(SlhDsaSha2_192sKeypair),
        SignatureSuite::SlhDsaSha2_256f => standard_keypair!(SlhDsaSha2_256fKeypair),
        SignatureSuite::SlhDsaSha2_256s => standard_keypair!(SlhDsaSha2_256sKeypair),
        SignatureSuite::SlhDsaShake128f => standard_keypair!(SlhDsaShake128fKeypair),
        SignatureSuite::SlhDsaShake128s => standard_keypair!(SlhDsaShake128sKeypair),
        SignatureSuite::SlhDsaShake192f => standard_keypair!(SlhDsaShake192fKeypair),
        SignatureSuite::SlhDsaShake192s => standard_keypair!(SlhDsaShake192sKeypair),
        SignatureSuite::SlhDsaShake256f => standard_keypair!(SlhDsaShake256fKeypair),
        SignatureSuite::SlhDsaShake256s => standard_keypair!(SlhDsaShake256sKeypair),
        _ => return Err(CryptoError::Operation("not a standardized suite".into())),
    };
    Ok((public_key, secret_key))
}

fn sign(suite: SignatureSuite, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    match suite {
        SignatureSuite::Dilithium2 => sign_legacy_dilithium!(dilithium2, secret_key, message),
        SignatureSuite::Dilithium3 => sign_legacy_dilithium!(dilithium3, secret_key, message),
        SignatureSuite::Dilithium5 => sign_legacy_dilithium!(dilithium5, secret_key, message),
        SignatureSuite::SphincsSha2_128f => {
            sign_legacy_sphincs!(sphincssha2128fsimple, secret_key, message)
        }
        SignatureSuite::SphincsSha2_128s => {
            sign_legacy_sphincs!(sphincssha2128ssimple, secret_key, message)
        }
        SignatureSuite::SphincsSha2_192f => {
            sign_legacy_sphincs!(sphincssha2192fsimple, secret_key, message)
        }
        SignatureSuite::SphincsSha2_192s => {
            sign_legacy_sphincs!(sphincssha2192ssimple, secret_key, message)
        }
        SignatureSuite::SphincsSha2_256f => {
            sign_legacy_sphincs!(sphincssha2256fsimple, secret_key, message)
        }
        SignatureSuite::SphincsSha2_256s => {
            sign_legacy_sphincs!(sphincssha2256ssimple, secret_key, message)
        }
        SignatureSuite::SphincsShake128f => {
            sign_legacy_sphincs!(sphincsshake128fsimple, secret_key, message)
        }
        SignatureSuite::SphincsShake128s => {
            sign_legacy_sphincs!(sphincsshake128ssimple, secret_key, message)
        }
        SignatureSuite::SphincsShake192f => {
            sign_legacy_sphincs!(sphincsshake192fsimple, secret_key, message)
        }
        SignatureSuite::SphincsShake192s => {
            sign_legacy_sphincs!(sphincsshake192ssimple, secret_key, message)
        }
        SignatureSuite::SphincsShake256f => {
            sign_legacy_sphincs!(sphincsshake256fsimple, secret_key, message)
        }
        SignatureSuite::SphincsShake256s => {
            sign_legacy_sphincs!(sphincsshake256ssimple, secret_key, message)
        }
        _ => sign_standardized(suite, secret_key, message),
    }
}

fn sign_standardized(
    suite: SignatureSuite,
    secret_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use pqc_sig::fips204::{MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair};
    use pqc_sig::fips205::*;

    let signature = match suite {
        SignatureSuite::MlDsa44 => MlDsa44Keypair::from_secret_key_bytes(secret_key)
            .map_err(operation_error)?
            .sign_deterministic(message)
            .map_err(operation_error)?,
        SignatureSuite::MlDsa65 => MlDsa65Keypair::from_secret_key_bytes(secret_key)
            .map_err(operation_error)?
            .sign_deterministic(message)
            .map_err(operation_error)?,
        SignatureSuite::MlDsa87 => MlDsa87Keypair::from_secret_key_bytes(secret_key)
            .map_err(operation_error)?
            .sign_deterministic(message)
            .map_err(operation_error)?,
        SignatureSuite::SlhDsaSha2_128f => {
            standard_sign!(SlhDsaSha2_128fKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaSha2_128s => {
            standard_sign!(SlhDsaSha2_128sKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaSha2_192f => {
            standard_sign!(SlhDsaSha2_192fKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaSha2_192s => {
            standard_sign!(SlhDsaSha2_192sKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaSha2_256f => {
            standard_sign!(SlhDsaSha2_256fKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaSha2_256s => {
            standard_sign!(SlhDsaSha2_256sKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaShake128f => {
            standard_sign!(SlhDsaShake128fKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaShake128s => {
            standard_sign!(SlhDsaShake128sKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaShake192f => {
            standard_sign!(SlhDsaShake192fKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaShake192s => {
            standard_sign!(SlhDsaShake192sKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaShake256f => {
            standard_sign!(SlhDsaShake256fKeypair, secret_key, message)
        }
        SignatureSuite::SlhDsaShake256s => {
            standard_sign!(SlhDsaShake256sKeypair, secret_key, message)
        }
        _ => return Err(CryptoError::Operation("not a standardized suite".into())),
    };
    Ok(signature.bytes)
}

fn verify_standardized(
    suite: SignatureSuite,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    use pqc_sig::fips204::{MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair};
    use pqc_sig::fips205::*;
    use pqc_sig::types::{SigPublicKey, Signature};

    let algorithm = suite
        .standardized_algorithm()
        .ok_or(CryptoError::InvalidSignature)?;
    let key = SigPublicKey::new(algorithm, public_key.to_vec());
    let sig = Signature::new(algorithm, signature.to_vec());
    let result = match suite {
        SignatureSuite::MlDsa44 => MlDsa44Keypair::verify(&key, message, &sig),
        SignatureSuite::MlDsa65 => MlDsa65Keypair::verify(&key, message, &sig),
        SignatureSuite::MlDsa87 => MlDsa87Keypair::verify(&key, message, &sig),
        SignatureSuite::SlhDsaSha2_128f => {
            standard_verify!(SlhDsaSha2_128fKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaSha2_128s => {
            standard_verify!(SlhDsaSha2_128sKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaSha2_192f => {
            standard_verify!(SlhDsaSha2_192fKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaSha2_192s => {
            standard_verify!(SlhDsaSha2_192sKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaSha2_256f => {
            standard_verify!(SlhDsaSha2_256fKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaSha2_256s => {
            standard_verify!(SlhDsaSha2_256sKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaShake128f => {
            standard_verify!(SlhDsaShake128fKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaShake128s => {
            standard_verify!(SlhDsaShake128sKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaShake192f => {
            standard_verify!(SlhDsaShake192fKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaShake192s => {
            standard_verify!(SlhDsaShake192sKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaShake256f => {
            standard_verify!(SlhDsaShake256fKeypair, &key, message, &sig)
        }
        SignatureSuite::SlhDsaShake256s => {
            standard_verify!(SlhDsaShake256sKeypair, &key, message, &sig)
        }
        _ => return Err(CryptoError::InvalidSignature),
    };
    result.map_err(|_| CryptoError::InvalidSignature)
}

fn operation_error(error: impl std::fmt::Debug) -> CryptoError {
    CryptoError::Operation(format!("{error:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_ids_round_trip_and_reject_unknown_values() {
        let suites = [
            SignatureSuite::Dilithium2,
            SignatureSuite::Dilithium3,
            SignatureSuite::Dilithium5,
            SignatureSuite::SphincsSha2_128f,
            SignatureSuite::SphincsSha2_128s,
            SignatureSuite::SphincsSha2_192f,
            SignatureSuite::SphincsSha2_192s,
            SignatureSuite::SphincsSha2_256f,
            SignatureSuite::SphincsSha2_256s,
            SignatureSuite::SphincsShake128f,
            SignatureSuite::SphincsShake128s,
            SignatureSuite::SphincsShake192f,
            SignatureSuite::SphincsShake192s,
            SignatureSuite::SphincsShake256f,
            SignatureSuite::SphincsShake256s,
            SignatureSuite::MlDsa44,
            SignatureSuite::MlDsa65,
            SignatureSuite::MlDsa87,
            SignatureSuite::SlhDsaSha2_128f,
            SignatureSuite::SlhDsaSha2_128s,
            SignatureSuite::SlhDsaSha2_192f,
            SignatureSuite::SlhDsaSha2_192s,
            SignatureSuite::SlhDsaSha2_256f,
            SignatureSuite::SlhDsaSha2_256s,
            SignatureSuite::SlhDsaShake128f,
            SignatureSuite::SlhDsaShake128s,
            SignatureSuite::SlhDsaShake192f,
            SignatureSuite::SlhDsaShake192s,
            SignatureSuite::SlhDsaShake256f,
            SignatureSuite::SlhDsaShake256s,
        ];
        for suite in suites {
            assert_eq!(SignatureSuite::from_wire_id(suite.wire_id()), Some(suite));
        }
        assert_eq!(SignatureSuite::from_wire_id(0), None);
        assert_eq!(SignatureSuite::from_wire_id(31), None);
    }

    #[test]
    fn standardized_signatures_are_bound_to_the_message_and_suite() {
        let keys = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let restored = KeyPair::from_parts(
            keys.suite(),
            keys.public_key().to_vec(),
            keys.secret_key_bytes().to_vec(),
        )
        .unwrap();
        assert_eq!(restored.address(), keys.address());
        let signature = keys.sign(b"transaction signing test").unwrap();
        verify(
            keys.suite(),
            keys.public_key(),
            b"transaction signing test",
            &signature,
        )
        .unwrap();
        assert!(
            verify(
                keys.suite(),
                keys.public_key(),
                b"changed transaction",
                &signature
            )
            .is_err()
        );
        assert_ne!(
            keys.address(),
            Address::from_public_key(SignatureSuite::MlDsa65, keys.public_key())
        );
    }

    #[test]
    fn legacy_dilithium_round_trips() {
        let keys = KeyPair::generate(SignatureSuite::Dilithium2).unwrap();
        let signature = keys.sign(b"legacy transaction signing test").unwrap();
        verify(
            keys.suite(),
            keys.public_key(),
            b"legacy transaction signing test",
            &signature,
        )
        .unwrap();
    }

    #[test]
    fn legacy_sphincs_plus_round_trips() {
        let keys = KeyPair::generate(SignatureSuite::SphincsSha2_128f).unwrap();
        let signature = keys.sign(b"legacy SPHINCS+ transaction test").unwrap();
        verify(
            keys.suite(),
            keys.public_key(),
            b"legacy SPHINCS+ transaction test",
            &signature,
        )
        .unwrap();
    }

    #[test]
    fn standardized_slh_dsa_round_trips() {
        let keys = KeyPair::generate(SignatureSuite::SlhDsaSha2_128s).unwrap();
        let signature = keys.sign(b"standardized SLH-DSA transaction test").unwrap();
        verify(
            keys.suite(),
            keys.public_key(),
            b"standardized SLH-DSA transaction test",
            &signature,
        )
        .unwrap();
    }
}
