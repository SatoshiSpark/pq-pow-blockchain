//! Encrypted, file-backed storage for standardized PQ wallet keys.

use std::{
    cmp::Reverse,
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    crypto::{Address, CryptoError, KeyPair, SignatureSuite},
    p2p::AddressUtxo,
    transaction::{MAX_TRANSACTION_SIZE, OutPoint, Transaction, TransactionError, TxOutput},
};

const FILE_VERSION: u16 = 1;
const PLAINTEXT_MAGIC: &[u8; 4] = b"QWLT";
const KDF_NAME: &str = "argon2id-v19-m65536-t3-p1";
const AEAD_NAME: &str = "xchacha20-poly1305";
const ASSOCIATED_DATA: &[u8] = b"pq-pow-blockchain/wallet/v1";
const SALT_SIZE: usize = 16;
const NONCE_SIZE: usize = 24;
const KEY_SIZE: usize = 32;
const ARGON_MEMORY_KIB: u32 = 65_536;
const ARGON_ITERATIONS: u32 = 3;
const ARGON_LANES: u32 = 1;
const MAX_WALLET_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_WALLET_KEYS: usize = 256;
const MAX_LABEL_BYTES: usize = 64;

/// One wallet key and its human-readable local label.
#[derive(Debug)]
struct WalletKey {
    label: String,
    keypair: KeyPair,
}

/// Wallet data held in memory after successful decryption.
#[derive(Debug)]
pub struct Wallet {
    path: PathBuf,
    keys: Vec<WalletKey>,
}

/// Fee policy used when constructing a wallet transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeePolicy {
    /// Pay this exact amount in atomic currency units; zero is valid.
    Absolute(u128),
    /// Pay at least this many atomic units per serialized transaction byte;
    /// zero is valid.
    RatePerByte(u128),
}

/// A signed transaction and its actual input-minus-output fee.
#[derive(Clone, Debug)]
pub struct WalletPayment {
    /// Fully signed transaction ready for node submission.
    pub transaction: Transaction,
    /// Exact fee represented by the signed transaction.
    pub fee: u128,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WalletEnvelope {
    format_version: u16,
    kdf: String,
    aead: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// Wallet file, encryption, or key validation errors.
#[derive(Debug, Error)]
pub enum WalletError {
    /// File access failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The encrypted envelope was not valid JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// A restored keypair did not pass its cryptographic self-check.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The transaction could not be signed or sized.
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    /// Password-based key derivation failed.
    #[error("wallet key derivation failed: {0}")]
    KeyDerivation(String),
    /// The file is not a supported wallet format.
    #[error("invalid wallet file: {0}")]
    InvalidFormat(String),
    /// Authentication failed; the password may be wrong or the file altered.
    #[error("wallet could not be decrypted; check the passphrase and file integrity")]
    AuthenticationFailed,
    /// A new passphrase did not meet the minimum length requirement.
    #[error("wallet passphrase must contain at least 12 characters")]
    WeakPassphrase,
    /// A wallet already exists at the requested path.
    #[error("wallet file already exists at {0}")]
    AlreadyExists(String),
    /// A new key used a legacy, non-consensus signature suite.
    #[error("wallet keys must use a standardized signature suite")]
    UnsupportedSuite,
    /// A label was malformed or already used.
    #[error("wallet key label is invalid or already exists")]
    InvalidLabel,
    /// The wallet reached its configured key limit.
    #[error("wallet cannot contain more than {MAX_WALLET_KEYS} keys")]
    KeyLimit,
    /// Selected wallet UTXOs cannot cover the amount and chosen fee.
    #[error("wallet balance is insufficient for the amount and fee")]
    InsufficientFunds,
    /// Atomic amount arithmetic overflowed.
    #[error("wallet amount arithmetic overflowed")]
    AmountOverflow,
    /// The signed transaction exceeds the consensus transaction size limit.
    #[error("signed transaction exceeds the {MAX_TRANSACTION_SIZE}-byte limit")]
    TransactionTooLarge,
}

impl Wallet {
    /// Creates and encrypts a wallet with one newly generated key.
    ///
    /// The destination is created exclusively; this never overwrites an
    /// existing wallet file.
    pub fn create(
        path: impl AsRef<Path>,
        passphrase: &str,
        suite: SignatureSuite,
        label: impl Into<String>,
    ) -> Result<Self, WalletError> {
        validate_passphrase(passphrase)?;
        validate_suite(suite)?;
        let label = label.into();
        validate_label(&label)?;

        let path = path.as_ref().to_path_buf();
        let wallet = Self {
            path,
            keys: vec![WalletKey {
                label,
                keypair: KeyPair::generate(suite)?,
            }],
        };
        wallet.write_new(passphrase)?;
        Ok(wallet)
    }

    /// Opens and decrypts an existing wallet file.
    pub fn open(path: impl AsRef<Path>, passphrase: &str) -> Result<Self, WalletError> {
        let path = path.as_ref().to_path_buf();
        let metadata = fs::metadata(&path)?;
        if metadata.len() > MAX_WALLET_FILE_SIZE {
            return Err(WalletError::InvalidFormat(
                "wallet file exceeds the maximum supported size".into(),
            ));
        }
        restrict_file_permissions(&path)?;
        let mut file = File::open(&path)?;
        let mut encoded = Vec::with_capacity(metadata.len() as usize);
        file.read_to_end(&mut encoded)?;
        if encoded.len() as u64 > MAX_WALLET_FILE_SIZE {
            return Err(WalletError::InvalidFormat(
                "wallet file exceeds the maximum supported size".into(),
            ));
        }

        let envelope: WalletEnvelope = serde_json::from_slice(&encoded)?;
        if envelope.format_version != FILE_VERSION
            || envelope.kdf != KDF_NAME
            || envelope.aead != AEAD_NAME
        {
            return Err(WalletError::InvalidFormat(
                "unsupported wallet version or encryption parameters".into(),
            ));
        }
        let salt = decode_hex(&envelope.salt)?;
        let nonce = decode_hex(&envelope.nonce)?;
        let ciphertext = decode_hex(&envelope.ciphertext)?;
        if salt.len() != SALT_SIZE || nonce.len() != NONCE_SIZE || ciphertext.is_empty() {
            return Err(WalletError::InvalidFormat(
                "salt, nonce, or ciphertext has an invalid length".into(),
            ));
        }

        let encryption_key = derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&encryption_key[..])
            .map_err(|_| WalletError::AuthenticationFailed)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: ASSOCIATED_DATA,
                    },
                )
                .map_err(|_| WalletError::AuthenticationFailed)?,
        );
        let keys = decode_wallet_keys(&plaintext)?;
        if keys.is_empty() {
            return Err(WalletError::InvalidFormat("wallet contains no keys".into()));
        }
        Ok(Self { path, keys })
    }

    /// Returns wallet entries in their stored order.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &KeyPair)> {
        self.keys
            .iter()
            .map(|entry| (entry.label.as_str(), &entry.keypair))
    }

    /// Finds the signing key corresponding to an address in this wallet.
    pub fn key_for_address(&self, address: Address) -> Option<&KeyPair> {
        self.keys
            .iter()
            .find(|entry| entry.keypair.address() == address)
            .map(|entry| &entry.keypair)
    }

    /// Builds a signed payment from unreserved wallet UTXOs.
    ///
    /// UTXOs are selected largest-first. Change returns to the first wallet
    /// address. Fee rates use the canonical signed transaction size; a
    /// zero-valued rate and a zero absolute fee are both accepted.
    pub fn build_payment(
        &self,
        utxos: &[AddressUtxo],
        recipient: Address,
        amount: u128,
        fee_policy: FeePolicy,
    ) -> Result<WalletPayment, WalletError> {
        if amount == 0 || !recipient.suite.is_standardized() {
            return Err(WalletError::InvalidFormat(
                "payment amount and recipient suite are invalid".into(),
            ));
        }
        let change_address = self
            .keys
            .first()
            .ok_or_else(|| WalletError::InvalidFormat("wallet contains no keys".into()))?
            .keypair
            .address();

        let mut candidates: Vec<_> = utxos
            .iter()
            .filter(|utxo| {
                !utxo.reserved_by_mempool && self.key_for_address(utxo.output.address).is_some()
            })
            .collect();
        candidates.sort_by_key(|utxo| Reverse(utxo.output.amount));

        let mut seen = HashSet::with_capacity(candidates.len());
        let mut selected = Vec::new();
        let mut input_value = 0u128;
        for utxo in candidates {
            if !seen.insert(utxo.outpoint) {
                continue;
            }
            input_value = input_value
                .checked_add(utxo.output.amount)
                .ok_or(WalletError::AmountOverflow)?;
            selected.push(utxo);

            match fee_policy {
                FeePolicy::Absolute(fee) => {
                    if let Some(required) = amount.checked_add(fee)
                        && input_value >= required
                    {
                        let change = input_value - required;
                        let transaction = sign_payment(
                            self,
                            &selected,
                            recipient,
                            amount,
                            (change > 0)
                                .then_some(change)
                                .map(|value| (change_address, value)),
                        )?;
                        return finish_payment(transaction, input_value, fee);
                    }
                }
                FeePolicy::RatePerByte(rate) => {
                    let estimated = sign_payment(
                        self,
                        &selected,
                        recipient,
                        amount,
                        Some((change_address, 1)),
                    )?;
                    let estimated_size = estimated.encoded_size()?;
                    if estimated_size <= MAX_TRANSACTION_SIZE {
                        let rate_size = u128::try_from(estimated_size)
                            .map_err(|_| WalletError::AmountOverflow)?;
                        let required_fee = rate
                            .checked_mul(rate_size)
                            .ok_or(WalletError::AmountOverflow)?;
                        if let Some(required) = amount.checked_add(required_fee)
                            && input_value >= required
                        {
                            let change = input_value - required;
                            let transaction = sign_payment(
                                self,
                                &selected,
                                recipient,
                                amount,
                                (change > 0).then_some((change_address, change)),
                            )?;
                            return finish_payment(transaction, input_value, required_fee);
                        }
                    }

                    if input_value >= amount {
                        let no_change = sign_payment(self, &selected, recipient, amount, None)?;
                        let encoded_size = no_change.encoded_size()?;
                        if encoded_size > MAX_TRANSACTION_SIZE {
                            return Err(WalletError::TransactionTooLarge);
                        }
                        let size = u128::try_from(encoded_size)
                            .map_err(|_| WalletError::AmountOverflow)?;
                        let minimum_fee =
                            rate.checked_mul(size).ok_or(WalletError::AmountOverflow)?;
                        let actual_fee = input_value - amount;
                        if actual_fee >= minimum_fee {
                            return finish_payment(no_change, input_value, actual_fee);
                        }
                    }
                }
            }
        }
        Err(WalletError::InsufficientFunds)
    }

    /// Generates another standardized key and saves the encrypted wallet.
    pub fn add_key(
        &mut self,
        passphrase: &str,
        suite: SignatureSuite,
        label: impl Into<String>,
    ) -> Result<Address, WalletError> {
        validate_passphrase(passphrase)?;
        validate_suite(suite)?;
        let label = label.into();
        validate_label(&label)?;
        if self.keys.len() >= MAX_WALLET_KEYS {
            return Err(WalletError::KeyLimit);
        }
        if self.keys.iter().any(|entry| entry.label == label) {
            return Err(WalletError::InvalidLabel);
        }

        let keypair = KeyPair::generate(suite)?;
        let address = keypair.address();
        self.keys.push(WalletKey { label, keypair });
        if let Err(error) = self.save(passphrase) {
            self.keys.pop();
            return Err(error);
        }
        Ok(address)
    }

    /// Re-encrypts the wallet with a new passphrase.
    pub fn change_passphrase(
        &self,
        old_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<(), WalletError> {
        let verified = Self::open(&self.path, old_passphrase)?;
        if verified.keys.len() != self.keys.len()
            || verified
                .keys
                .iter()
                .zip(&self.keys)
                .any(|(stored, current)| {
                    stored.label != current.label
                        || stored.keypair.address() != current.keypair.address()
                })
        {
            return Err(WalletError::AuthenticationFailed);
        }
        validate_passphrase(new_passphrase)?;
        self.save(new_passphrase)
    }

    fn save(&self, passphrase: &str) -> Result<(), WalletError> {
        let encoded = self.encrypt(passphrase)?;
        atomic_replace(&self.path, &encoded)?;
        Ok(())
    }

    fn write_new(&self, passphrase: &str) -> Result<(), WalletError> {
        let encoded = self.encrypt(passphrase)?;
        if let Some(parent) = usable_parent(&self.path) {
            fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        set_private_permissions(&mut options);
        match options.open(&self.path) {
            Ok(mut file) => {
                let result = file.write_all(&encoded).and_then(|()| file.sync_all());
                drop(file);
                if let Err(error) = result {
                    let _ = fs::remove_file(&self.path);
                    return Err(WalletError::Io(error));
                }
                sync_parent(&self.path)?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(WalletError::AlreadyExists(self.path.display().to_string()))
            }
            Err(error) => Err(WalletError::Io(error)),
        }
    }

    fn encrypt(&self, passphrase: &str) -> Result<Vec<u8>, WalletError> {
        validate_passphrase(passphrase)?;
        let plaintext = encode_wallet_keys(&self.keys)?;
        let mut salt = [0u8; SALT_SIZE];
        let mut nonce = [0u8; NONCE_SIZE];
        let mut rng = OsRng;
        rng.try_fill_bytes(&mut salt)
            .map_err(|error| WalletError::KeyDerivation(error.to_string()))?;
        rng.try_fill_bytes(&mut nonce)
            .map_err(|error| WalletError::KeyDerivation(error.to_string()))?;

        let encryption_key = derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&encryption_key[..])
            .map_err(|_| WalletError::AuthenticationFailed)?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: ASSOCIATED_DATA,
                },
            )
            .map_err(|_| WalletError::AuthenticationFailed)?;
        let envelope = WalletEnvelope {
            format_version: FILE_VERSION,
            kdf: KDF_NAME.into(),
            aead: AEAD_NAME.into(),
            salt: encode_hex(&salt),
            nonce: encode_hex(&nonce),
            ciphertext: encode_hex(&ciphertext),
        };
        Ok(serde_json::to_vec_pretty(&envelope)?)
    }
}

fn sign_payment(
    wallet: &Wallet,
    inputs: &[&AddressUtxo],
    recipient: Address,
    amount: u128,
    change: Option<(Address, u128)>,
) -> Result<Transaction, WalletError> {
    let previous_outputs: Vec<OutPoint> = inputs.iter().map(|utxo| utxo.outpoint).collect();
    let mut outputs = vec![TxOutput {
        address: recipient,
        amount,
    }];
    if let Some((address, amount)) = change {
        if amount == 0 {
            return Err(WalletError::InvalidFormat(
                "change output must be positive".into(),
            ));
        }
        outputs.push(TxOutput { address, amount });
    }
    let signers: Vec<_> = inputs
        .iter()
        .map(|utxo| {
            wallet
                .key_for_address(utxo.output.address)
                .ok_or(WalletError::UnsupportedSuite)
        })
        .collect::<Result<_, _>>()?;
    Ok(Transaction::sign(&previous_outputs, outputs, &signers)?)
}

fn finish_payment(
    transaction: Transaction,
    input_value: u128,
    expected_fee: u128,
) -> Result<WalletPayment, WalletError> {
    let output_value = transaction.outputs.iter().try_fold(0u128, |sum, output| {
        sum.checked_add(output.amount)
            .ok_or(WalletError::AmountOverflow)
    })?;
    let fee = input_value
        .checked_sub(output_value)
        .ok_or(WalletError::InsufficientFunds)?;
    if fee != expected_fee {
        return Err(WalletError::InvalidFormat(
            "calculated payment fee does not match the selected policy".into(),
        ));
    }
    if transaction.encoded_size()? > MAX_TRANSACTION_SIZE {
        return Err(WalletError::TransactionTooLarge);
    }
    Ok(WalletPayment { transaction, fee })
}

fn validate_passphrase(passphrase: &str) -> Result<(), WalletError> {
    if passphrase.chars().count() < 12 {
        return Err(WalletError::WeakPassphrase);
    }
    Ok(())
}

fn validate_suite(suite: SignatureSuite) -> Result<(), WalletError> {
    if suite.is_standardized() {
        Ok(())
    } else {
        Err(WalletError::UnsupportedSuite)
    }
}

fn validate_label(label: &str) -> Result<(), WalletError> {
    if label.is_empty()
        || label.len() > MAX_LABEL_BYTES
        || !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'-' | b'_'))
    {
        return Err(WalletError::InvalidLabel);
    }
    Ok(())
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_SIZE]>, WalletError> {
    let params = Params::new(
        ARGON_MEMORY_KIB,
        ARGON_ITERATIONS,
        ARGON_LANES,
        Some(KEY_SIZE),
    )
    .map_err(|error| WalletError::KeyDerivation(error.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|error| WalletError::KeyDerivation(error.to_string()))?;
    Ok(key)
}

fn encode_wallet_keys(keys: &[WalletKey]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    if keys.len() > MAX_WALLET_KEYS {
        return Err(WalletError::KeyLimit);
    }
    let key_count = u16::try_from(keys.len())
        .map_err(|_| WalletError::InvalidFormat("too many keys".into()))?;
    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext.extend_from_slice(PLAINTEXT_MAGIC);
    plaintext.extend_from_slice(&FILE_VERSION.to_le_bytes());
    plaintext.extend_from_slice(&key_count.to_le_bytes());
    for entry in keys {
        validate_suite(entry.keypair.suite())?;
        validate_label(&entry.label)?;
        let label_len = u8::try_from(entry.label.len()).map_err(|_| WalletError::InvalidLabel)?;
        plaintext.push(entry.keypair.suite().wire_id());
        plaintext.push(label_len);
        plaintext.extend_from_slice(entry.label.as_bytes());
        append_bytes(&mut plaintext, entry.keypair.public_key())?;
        append_bytes(&mut plaintext, entry.keypair.secret_key_bytes())?;
    }
    Ok(plaintext)
}

fn append_bytes(buffer: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WalletError> {
    let length = u32::try_from(bytes.len())
        .map_err(|_| WalletError::InvalidFormat("key is too large".into()))?;
    buffer.extend_from_slice(&length.to_le_bytes());
    buffer.extend_from_slice(bytes);
    Ok(())
}

fn decode_wallet_keys(plaintext: &[u8]) -> Result<Vec<WalletKey>, WalletError> {
    let mut reader = WalletReader::new(plaintext);
    if reader.read_exact(4)? != PLAINTEXT_MAGIC {
        return Err(WalletError::InvalidFormat(
            "decrypted data has an invalid magic value".into(),
        ));
    }
    if reader.read_u16()? != FILE_VERSION {
        return Err(WalletError::InvalidFormat(
            "unsupported decrypted wallet version".into(),
        ));
    }
    let count = usize::from(reader.read_u16()?);
    if count == 0 || count > MAX_WALLET_KEYS {
        return Err(WalletError::InvalidFormat(
            "decrypted wallet has an invalid key count".into(),
        ));
    }

    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        let suite_id = reader.read_u8()?;
        let suite = SignatureSuite::from_wire_id(suite_id).ok_or(WalletError::UnsupportedSuite)?;
        validate_suite(suite)?;
        let label_len = usize::from(reader.read_u8()?);
        let label = std::str::from_utf8(reader.read_exact(label_len)?)
            .map_err(|_| WalletError::InvalidFormat("key label is not UTF-8".into()))?
            .to_owned();
        validate_label(&label)?;
        if keys.iter().any(|entry: &WalletKey| entry.label == label) {
            return Err(WalletError::InvalidLabel);
        }

        let public_key = reader.read_bytes()?.to_vec();
        let secret_key = reader.read_bytes()?.to_vec();
        let keypair = KeyPair::from_parts(suite, public_key, secret_key)?;
        if keys
            .iter()
            .any(|entry: &WalletKey| entry.keypair.address() == keypair.address())
        {
            return Err(WalletError::InvalidFormat("duplicate key address".into()));
        }
        keys.push(WalletKey { label, keypair });
    }
    if !reader.is_finished() {
        return Err(WalletError::InvalidFormat(
            "trailing bytes in decrypted wallet".into(),
        ));
    }
    Ok(keys)
}

struct WalletReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> WalletReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn read_exact(&mut self, count: usize) -> Result<&'a [u8], WalletError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or_else(|| WalletError::InvalidFormat("wallet length overflow".into()))?;
        let bytes = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| WalletError::InvalidFormat("truncated wallet data".into()))?;
        self.offset = end;
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8, WalletError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, WalletError> {
        let bytes: [u8; 2] = self
            .read_exact(2)?
            .try_into()
            .map_err(|_| WalletError::InvalidFormat("truncated wallet data".into()))?;
        Ok(u16::from_le_bytes(bytes))
    }

    fn read_u32(&mut self) -> Result<u32, WalletError> {
        let bytes: [u8; 4] = self
            .read_exact(4)?
            .try_into()
            .map_err(|_| WalletError::InvalidFormat("truncated wallet data".into()))?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], WalletError> {
        let length = usize::try_from(self.read_u32()?)
            .map_err(|_| WalletError::InvalidFormat("key length overflow".into()))?;
        self.read_exact(length)
    }

    fn is_finished(&self) -> bool {
        self.offset == self.data.len()
    }
}

fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    if let Some(parent) = usable_parent(path) {
        fs::create_dir_all(parent)?;
    }
    let mut random = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|error| WalletError::KeyDerivation(error.to_string()))?;
    let temporary_path = path.with_extension(format!("wallet-tmp-{}", encode_hex(&random)));

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        set_private_permissions(&mut options);
        let mut file = options.open(&temporary_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary_path, path)?;
        sync_parent(path)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result.map_err(WalletError::Io)
}

fn usable_parent(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
}

fn sync_parent(path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = usable_parent(path) {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_permissions(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn set_private_permissions(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path)?;
    if metadata.permissions().mode() & 0o077 != 0 {
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn decode_hex(value: &str) -> Result<Vec<u8>, WalletError> {
    if !value.len().is_multiple_of(2) {
        return Err(WalletError::InvalidFormat(
            "encrypted field is not valid hexadecimal".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let high = hex_nibble(pair[0]).ok_or_else(|| {
            WalletError::InvalidFormat("encrypted field is not valid hexadecimal".into())
        })?;
        let low = hex_nibble(pair[1]).ok_or_else(|| {
            WalletError::InvalidFormat("encrypted field is not valid hexadecimal".into())
        })?;
        bytes.push(high << 4 | low);
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::BASE_UNITS_PER_COIN;
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_PASSPHRASE: &str = "correct horse battery staple";

    fn temp_wallet_path() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pq-pow-wallet-{}-{nonce}.json", std::process::id()))
    }

    #[test]
    fn wallet_round_trips_keys_without_writing_secret_bytes_in_plaintext() {
        let path = temp_wallet_path();
        let wallet =
            Wallet::create(&path, TEST_PASSPHRASE, SignatureSuite::MlDsa44, "primary").unwrap();
        let address = wallet.entries().next().unwrap().1.address();
        let secret = wallet
            .entries()
            .next()
            .unwrap()
            .1
            .secret_key_bytes()
            .to_vec();
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let reopened = Wallet::open(&path, TEST_PASSPHRASE).unwrap();
        assert_eq!(reopened.entries().next().unwrap().1.address(), address);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn wallet_rejects_wrong_passphrase_and_modified_ciphertext() {
        let path = temp_wallet_path();
        Wallet::create(&path, TEST_PASSPHRASE, SignatureSuite::MlDsa44, "primary").unwrap();
        assert!(matches!(
            Wallet::open(&path, "a different long passphrase"),
            Err(WalletError::AuthenticationFailed)
        ));

        let mut envelope: WalletEnvelope =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut ciphertext = decode_hex(&envelope.ciphertext).unwrap();
        ciphertext[0] ^= 1;
        envelope.ciphertext = encode_hex(&ciphertext);
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(matches!(
            Wallet::open(&path, TEST_PASSPHRASE),
            Err(WalletError::AuthenticationFailed)
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn wallet_passphrase_change_authenticates_old_and_replaces_encryption() {
        let path = temp_wallet_path();
        let wallet =
            Wallet::create(&path, TEST_PASSPHRASE, SignatureSuite::MlDsa44, "primary").unwrap();
        let address = wallet.entries().next().unwrap().1.address();
        assert!(matches!(
            wallet.change_passphrase("incorrect horse battery staple", "new strong passphrase"),
            Err(WalletError::AuthenticationFailed)
        ));

        wallet
            .change_passphrase(TEST_PASSPHRASE, "new strong passphrase")
            .unwrap();
        assert!(matches!(
            Wallet::open(&path, TEST_PASSPHRASE),
            Err(WalletError::AuthenticationFailed)
        ));
        let restored = Wallet::open(&path, "new strong passphrase").unwrap();
        assert_eq!(restored.entries().next().unwrap().1.address(), address);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn wallet_adds_only_unique_labeled_standardized_keys() {
        let path = temp_wallet_path();
        let mut wallet =
            Wallet::create(&path, TEST_PASSPHRASE, SignatureSuite::MlDsa44, "primary").unwrap();
        let address = wallet
            .add_key(TEST_PASSPHRASE, SignatureSuite::SlhDsaSha2_128f, "backup")
            .unwrap();
        assert!(wallet.key_for_address(address).is_some());
        assert!(matches!(
            wallet.add_key(TEST_PASSPHRASE, SignatureSuite::MlDsa65, "backup"),
            Err(WalletError::InvalidLabel)
        ));
        assert!(matches!(
            wallet.add_key(TEST_PASSPHRASE, SignatureSuite::Dilithium2, "legacy"),
            Err(WalletError::UnsupportedSuite)
        ));
        let reopened = Wallet::open(&path, TEST_PASSPHRASE).unwrap();
        assert_eq!(reopened.entries().count(), 2);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn wallet_create_never_overwrites_an_existing_file() {
        let path = temp_wallet_path();
        Wallet::create(&path, TEST_PASSPHRASE, SignatureSuite::MlDsa44, "primary").unwrap();
        assert!(matches!(
            Wallet::create(
                &path,
                TEST_PASSPHRASE,
                SignatureSuite::MlDsa44,
                "replacement"
            ),
            Err(WalletError::AlreadyExists(_))
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn wallet_requires_a_long_passphrase_and_valid_labels() {
        assert!(matches!(
            Wallet::create(
                temp_wallet_path(),
                "short",
                SignatureSuite::MlDsa44,
                "primary"
            ),
            Err(WalletError::WeakPassphrase)
        ));
        assert!(matches!(
            Wallet::create(
                temp_wallet_path(),
                TEST_PASSPHRASE,
                SignatureSuite::MlDsa44,
                "bad\u{1b}label"
            ),
            Err(WalletError::InvalidLabel)
        ));
    }

    #[test]
    fn zero_absolute_and_rate_fees_build_valid_signed_payments() {
        let path = temp_wallet_path();
        let wallet =
            Wallet::create(&path, TEST_PASSPHRASE, SignatureSuite::MlDsa44, "primary").unwrap();
        let sender = wallet.entries().next().unwrap().1;
        let sender_address = sender.address();
        let recipient = Address {
            suite: SignatureSuite::MlDsa65,
            public_key_hash: [9; 32],
        };
        let outpoint = OutPoint {
            transaction_id: [7; 32],
            output_index: 0,
        };
        let utxo = AddressUtxo {
            outpoint,
            output: TxOutput {
                address: sender_address,
                amount: 2 * BASE_UNITS_PER_COIN,
            },
            created_height: 1,
            coinbase: false,
            reserved_by_mempool: false,
        };

        for policy in [FeePolicy::Absolute(0), FeePolicy::RatePerByte(0)] {
            let payment = wallet
                .build_payment(
                    std::slice::from_ref(&utxo),
                    recipient,
                    BASE_UNITS_PER_COIN,
                    policy,
                )
                .unwrap();
            assert_eq!(payment.fee, 0);
            payment.transaction.verify_signatures().unwrap();
            assert_eq!(
                payment
                    .transaction
                    .outputs
                    .iter()
                    .map(|output| output.amount)
                    .sum::<u128>(),
                2 * BASE_UNITS_PER_COIN
            );
        }

        let mut reserved = utxo;
        reserved.reserved_by_mempool = true;
        assert!(matches!(
            wallet.build_payment(
                &[reserved],
                recipient,
                BASE_UNITS_PER_COIN,
                FeePolicy::Absolute(0)
            ),
            Err(WalletError::InsufficientFunds)
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn fee_rate_is_applied_to_the_exact_signed_transaction_size() {
        let path = temp_wallet_path();
        let wallet =
            Wallet::create(&path, TEST_PASSPHRASE, SignatureSuite::MlDsa44, "primary").unwrap();
        let sender = wallet.entries().next().unwrap().1;
        let utxo = AddressUtxo {
            outpoint: OutPoint {
                transaction_id: [8; 32],
                output_index: 0,
            },
            output: TxOutput {
                address: sender.address(),
                amount: 2 * BASE_UNITS_PER_COIN,
            },
            created_height: 1,
            coinbase: false,
            reserved_by_mempool: false,
        };
        let rate = 3u128;
        let payment = wallet
            .build_payment(
                &[utxo],
                Address {
                    suite: SignatureSuite::MlDsa44,
                    public_key_hash: [10; 32],
                },
                BASE_UNITS_PER_COIN,
                FeePolicy::RatePerByte(rate),
            )
            .unwrap();
        assert_eq!(
            payment.fee,
            rate * payment.transaction.encoded_size().unwrap() as u128
        );
        fs::remove_file(path).unwrap();
    }
}
