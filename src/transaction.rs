//! Canonically encoded UTXO transactions.
//!
//! The transaction body is only a list of referenced outputs and a list of
//! pay-to-PQ-key-hash outputs. Each input additionally carries the public key
//! and signature needed to authorize spending its referenced output.

use crate::crypto::{Address, CryptoError, Hash, KeyPair, SignatureSuite, verify};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum encoded transaction size, including all public keys and signatures.
pub const MAX_TRANSACTION_SIZE: usize = 1024 * 1024;
/// Number of fractional decimal digits in a whole coin.
pub const DECIMAL_PLACES: usize = 18;
/// Number of atomic units in one whole coin.
pub const BASE_UNITS_PER_COIN: u128 = 1_000_000_000_000_000_000;
const MAX_INPUTS: usize = 100_000;
const MAX_OUTPUTS: usize = 100_000;

/// Formats an integer amount as a decimal coin value without floating point.
pub fn format_coin_amount(amount: u128) -> String {
    let whole = amount / BASE_UNITS_PER_COIN;
    let fractional = amount % BASE_UNITS_PER_COIN;
    if fractional == 0 {
        return whole.to_string();
    }
    let fractional = format!("{fractional:0width$}", width = DECIMAL_PLACES);
    format!("{whole}.{}", fractional.trim_end_matches('0'))
}

/// Parses a decimal coin value into atomic units without floating point.
pub fn parse_coin_amount(value: &str) -> Result<u128, AmountError> {
    if value.is_empty() || value.starts_with('-') || value.starts_with('+') {
        return Err(AmountError::InvalidSyntax);
    }
    let mut parts = value.split('.');
    let whole = parts.next().ok_or(AmountError::InvalidSyntax)?;
    let fractional = parts.next();
    if parts.next().is_some()
        || whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(AmountError::InvalidSyntax);
    }
    let whole = whole
        .parse::<u128>()
        .map_err(|_| AmountError::AmountOverflow)?;
    let whole_units = whole
        .checked_mul(BASE_UNITS_PER_COIN)
        .ok_or(AmountError::AmountOverflow)?;
    let fractional_units = match fractional {
        None => 0,
        Some(digits) if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            if digits.len() > DECIMAL_PLACES {
                return Err(AmountError::TooManyDecimals);
            }
            let parsed = digits
                .parse::<u128>()
                .map_err(|_| AmountError::AmountOverflow)?;
            parsed
                .checked_mul(10u128.pow((DECIMAL_PLACES - digits.len()) as u32))
                .ok_or(AmountError::AmountOverflow)?
        }
        Some(_) => return Err(AmountError::InvalidSyntax),
    };
    whole_units
        .checked_add(fractional_units)
        .ok_or(AmountError::AmountOverflow)
}

/// Errors while parsing a decimal coin amount.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum AmountError {
    /// Input is empty, signed, malformed, or contains non-decimal characters.
    #[error("invalid decimal amount syntax")]
    InvalidSyntax,
    /// More than eighteen decimal places were provided.
    #[error("amount has more than 18 decimal places")]
    TooManyDecimals,
    /// The amount does not fit the atomic-unit integer type.
    #[error("amount exceeds the supported range")]
    AmountOverflow,
}

/// Identifies one output created by a prior transaction.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Hash, Serialize)]
pub struct OutPoint {
    /// Transaction or coinbase identifier.
    pub transaction_id: Hash,
    /// Zero-based index in the creating transaction's output list.
    pub output_index: u32,
}

/// A spendable output paying a PQ public-key hash.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TxOutput {
    /// Recipient's algorithm-tagged public-key hash.
    pub address: Address,
    /// Amount in the chain's smallest indivisible unit.
    pub amount: u128,
}

/// Input authorization witness. The signature is validated against the
/// address and suite of the referenced UTXO.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TxInput {
    /// Output being spent.
    pub previous_output: OutPoint,
    /// Algorithm used by the signing key.
    pub suite: SignatureSuite,
    /// Signing public key; its hash must match the referenced output.
    pub public_key: Vec<u8>,
    /// Signature of this input's transaction signing digest.
    pub signature: Vec<u8>,
}

/// A transaction's non-coinbase input/output data and per-input signatures.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Transaction {
    /// Referenced spendable outputs and their authorization witnesses.
    pub inputs: Vec<TxInput>,
    /// New outputs created by this transaction.
    pub outputs: Vec<TxOutput>,
}

/// Errors while creating or validating transaction encodings/signatures.
#[derive(Debug, Error)]
pub enum TransactionError {
    /// A transaction has too many inputs or outputs.
    #[error("transaction input/output count exceeds encoding limits")]
    CountLimit,
    /// A keypair does not align with the corresponding input.
    #[error("one signer is required for every input")]
    SignerCount,
    /// Signature generation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The transaction cannot be represented in the canonical wire format.
    #[error("transaction encoding size overflow")]
    SizeOverflow,
}

impl Transaction {
    /// Builds a transaction and signs each input with its corresponding key.
    ///
    /// Signers are positional: `signers[i]` signs `inputs[i]`. The consensus
    /// validator later checks each key against the previous output's address.
    pub fn sign(
        previous_outputs: &[OutPoint],
        outputs: Vec<TxOutput>,
        signers: &[&KeyPair],
    ) -> Result<Self, TransactionError> {
        if previous_outputs.len() != signers.len() {
            return Err(TransactionError::SignerCount);
        }
        if previous_outputs.len() > MAX_INPUTS || outputs.len() > MAX_OUTPUTS {
            return Err(TransactionError::CountLimit);
        }

        let body = encode_body(previous_outputs, &outputs)?;
        let digest = signing_digest(&body);
        let mut inputs = Vec::with_capacity(previous_outputs.len());
        for (index, (previous_output, signer)) in previous_outputs.iter().zip(signers).enumerate() {
            let message = input_signing_message(digest, index as u32, signer.suite());
            inputs.push(TxInput {
                previous_output: *previous_output,
                suite: signer.suite(),
                public_key: signer.public_key().to_vec(),
                signature: signer.sign(&message)?,
            });
        }
        Ok(Self { inputs, outputs })
    }

    /// Encodes the transaction using the protocol's canonical little-endian
    /// wire format. No JSON or platform-dependent serialization is involved.
    pub fn encode(&self) -> Result<Vec<u8>, TransactionError> {
        if self.inputs.len() > MAX_INPUTS || self.outputs.len() > MAX_OUTPUTS {
            return Err(TransactionError::CountLimit);
        }
        let mut bytes = Vec::with_capacity(self.encoded_size()?);
        bytes.extend_from_slice(b"TX01");
        bytes.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            bytes.extend_from_slice(&input.previous_output.transaction_id);
            bytes.extend_from_slice(&input.previous_output.output_index.to_le_bytes());
            bytes.push(input.suite.wire_id());
            put_bytes(&mut bytes, &input.public_key)?;
            put_bytes(&mut bytes, &input.signature)?;
        }
        bytes.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            encode_output(&mut bytes, output);
        }
        Ok(bytes)
    }

    /// Returns the canonical txid, including the public keys and signatures.
    pub fn txid(&self) -> Result<Hash, TransactionError> {
        let encoded = self.encode()?;
        Ok(domain_hash(b"pq-pow-blockchain/txid/v1", &encoded))
    }

    /// Returns the exact number of bytes produced by [`Transaction::encode`].
    pub fn encoded_size(&self) -> Result<usize, TransactionError> {
        if self.inputs.len() > MAX_INPUTS || self.outputs.len() > MAX_OUTPUTS {
            return Err(TransactionError::CountLimit);
        }
        let mut size = 12usize;
        for input in &self.inputs {
            size = size
                .checked_add(32 + 4 + 1 + 4)
                .and_then(|n| n.checked_add(input.public_key.len()))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(input.signature.len()))
                .ok_or(TransactionError::SizeOverflow)?;
        }
        size.checked_add(
            self.outputs
                .len()
                .checked_mul(1 + 32 + 16)
                .ok_or(TransactionError::SizeOverflow)?,
        )
        .ok_or(TransactionError::SizeOverflow)
    }

    /// Returns the signing digest for an input index and signing suite.
    pub fn signing_message(&self, input_index: usize) -> Option<Vec<u8>> {
        let input = self.inputs.get(input_index)?;
        let previous_outputs: Vec<_> = self.inputs.iter().map(|i| i.previous_output).collect();
        let body = encode_body(&previous_outputs, &self.outputs).ok()?;
        Some(input_signing_message(
            signing_digest(&body),
            input_index as u32,
            input.suite,
        ))
    }

    /// Verifies the mathematical validity of every input signature.
    ///
    /// UTXO ownership, duplicate inputs, and value conservation are consensus
    /// checks performed by the chain validator.
    pub fn verify_signatures(&self) -> Result<(), CryptoError> {
        let previous_outputs: Vec<_> = self
            .inputs
            .iter()
            .map(|input| input.previous_output)
            .collect();
        let body = encode_body(&previous_outputs, &self.outputs)
            .map_err(|_| CryptoError::InvalidSignature)?;
        let digest = signing_digest(&body);
        for (index, input) in self.inputs.iter().enumerate() {
            let index = u32::try_from(index).map_err(|_| CryptoError::InvalidSignature)?;
            let message = input_signing_message(digest, index, input.suite);
            verify(input.suite, &input.public_key, &message, &input.signature)?;
        }
        Ok(())
    }
}

pub(crate) fn encode_body(
    inputs: &[OutPoint],
    outputs: &[TxOutput],
) -> Result<Vec<u8>, TransactionError> {
    if inputs.len() > MAX_INPUTS || outputs.len() > MAX_OUTPUTS {
        return Err(TransactionError::CountLimit);
    }
    let mut bytes = Vec::with_capacity(8 + inputs.len() * 36 + outputs.len() * 49);
    bytes.extend_from_slice(b"TXB1");
    bytes.extend_from_slice(&(inputs.len() as u32).to_le_bytes());
    for input in inputs {
        bytes.extend_from_slice(&input.transaction_id);
        bytes.extend_from_slice(&input.output_index.to_le_bytes());
    }
    bytes.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
    for output in outputs {
        encode_output(&mut bytes, output);
    }
    Ok(bytes)
}

pub(crate) fn encode_output(bytes: &mut Vec<u8>, output: &TxOutput) {
    bytes.push(output.address.suite.wire_id());
    bytes.extend_from_slice(&output.address.public_key_hash);
    bytes.extend_from_slice(&output.amount.to_le_bytes());
}

pub(crate) fn domain_hash(domain: &[u8], data: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

fn signing_digest(body: &[u8]) -> Hash {
    domain_hash(b"pq-pow-blockchain/tx-signing/v1", body)
}

fn input_signing_message(digest: Hash, index: u32, suite: SignatureSuite) -> Vec<u8> {
    let mut message = Vec::with_capacity(32 + 4 + 1 + 28);
    message.extend_from_slice(b"pq-pow-blockchain/input-signature/v1");
    message.extend_from_slice(&digest);
    message.extend_from_slice(&index.to_le_bytes());
    message.push(suite.wire_id());
    message
}

fn put_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), TransactionError> {
    let len = u32::try_from(value.len()).map_err(|_| TransactionError::SizeOverflow)?;
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SignatureSuite;

    fn outpoint() -> OutPoint {
        OutPoint {
            transaction_id: [7; 32],
            output_index: 2,
        }
    }

    #[test]
    fn transaction_encoding_is_deterministic_and_txid_commits_to_signature() {
        let signer = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let output = TxOutput {
            address: signer.address(),
            amount: 10,
        };
        let tx = Transaction::sign(&[outpoint()], vec![output], &[&signer]).unwrap();
        assert_eq!(tx.encode().unwrap(), tx.encode().unwrap());
        assert_eq!(tx.encoded_size().unwrap(), tx.encode().unwrap().len());
        tx.verify_signatures().unwrap();

        let mut changed = tx.clone();
        changed.inputs[0].signature[0] ^= 1;
        assert_ne!(tx.txid().unwrap(), changed.txid().unwrap());
        assert!(changed.verify_signatures().is_err());
    }

    #[test]
    fn signing_requires_one_signer_per_input() {
        let keys = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        assert!(matches!(
            Transaction::sign(&[outpoint()], vec![], &[]),
            Err(TransactionError::SignerCount)
        ));
        let tx = Transaction::sign(&[], vec![], &[]).unwrap();
        assert_eq!(tx.inputs.len(), 0);
        assert!(!keys.public_key().is_empty());
    }

    #[test]
    fn decimal_amounts_round_trip_without_floating_point() {
        assert_eq!(parse_coin_amount("1").unwrap(), BASE_UNITS_PER_COIN);
        assert_eq!(parse_coin_amount("0.000000000000000001").unwrap(), 1);
        assert_eq!(
            parse_coin_amount("12.3400").unwrap(),
            12 * BASE_UNITS_PER_COIN + 340_000_000_000_000_000
        );
        assert_eq!(
            format_coin_amount(12 * BASE_UNITS_PER_COIN + 340_000_000_000_000_000),
            "12.34"
        );
        assert!(matches!(
            parse_coin_amount("0.0000000000000000001"),
            Err(AmountError::TooManyDecimals)
        ));
        assert!(matches!(
            parse_coin_amount("-1"),
            Err(AmountError::InvalidSyntax)
        ));
    }
}
