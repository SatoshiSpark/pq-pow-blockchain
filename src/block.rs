//! Block formats, Merkle commitments, and RandomX proof of work.

use crate::{
    crypto::Hash,
    transaction::{Transaction, TransactionError, TxOutput, domain_hash},
};
use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use thiserror::Error;

/// Maximum encoded block size. Oversized blocks are rejected, not reward-penalized.
pub const MAX_BLOCK_SIZE: usize = 4 * 1024 * 1024;
/// Fixed coinbase subsidy in the chain's smallest indivisible unit.
pub const BLOCK_SUBSIDY: u128 = crate::transaction::BASE_UNITS_PER_COIN;
/// Fixed RandomX key used by this prototype network. Production networks should
/// derive and rotate the key by epoch from agreed chain history.
pub const RANDOMX_KEY: &[u8] = b"pq-pow-blockchain-randomx-v1";
/// Public label hashed to identify this test network in block headers and P2P.
pub const NETWORK_ID_LABEL: &str = "pq-pow-blockchain/public-testnet/v1";
/// Stable identifier for this network; it is public and is not a secret.
pub static NETWORK_ID: LazyLock<Hash> =
    LazyLock::new(|| *blake3::hash(NETWORK_ID_LABEL.as_bytes()).as_bytes());
/// A relatively easy development target (expected one hit per 256 hashes).
pub const DEFAULT_TARGET: Hash = [
    0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// A block header committed to the previous block, transactions, and PoW data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockHeader {
    /// Header format version.
    pub version: u16,
    /// Parent block's RandomX hash; all zeroes for genesis.
    pub previous_block: Hash,
    /// Merkle root over the coinbase first, followed by regular transactions.
    pub merkle_root: Hash,
    /// Unix time in seconds.
    pub timestamp: u64,
    /// RandomX nonce.
    pub nonce: u64,
    /// Big-endian inclusive RandomX target.
    pub target: Hash,
}

impl BlockHeader {
    /// Encodes the header in the canonical protocol wire format.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(150);
        bytes.extend_from_slice(b"HDR2");
        bytes.extend_from_slice(&*NETWORK_ID);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.previous_block);
        bytes.extend_from_slice(&self.merkle_root);
        bytes.extend_from_slice(&self.timestamp.to_le_bytes());
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        bytes.extend_from_slice(&self.target);
        bytes
    }

    /// Computes the consensus proof-of-work hash for this header.
    pub fn pow_hash(&self, randomx: &RandomXEngine) -> Result<Hash, BlockError> {
        randomx.hash(&self.encode())
    }
}

/// Coinbase is a distinct block field and cannot be used as an ordinary spend.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CoinbaseTransaction {
    /// Height at which this reward is created.
    pub height: u64,
    /// Reward outputs. Their total must equal the subsidy plus block fees.
    pub outputs: Vec<TxOutput>,
}

impl CoinbaseTransaction {
    /// Canonical coinbase encoding, distinct from regular transaction encoding.
    pub fn encode(&self) -> Result<Vec<u8>, BlockError> {
        let output_count =
            u32::try_from(self.outputs.len()).map_err(|_| BlockError::EncodingSizeOverflow)?;
        let mut bytes = Vec::with_capacity(16 + self.outputs.len() * 49);
        bytes.extend_from_slice(b"CB01");
        bytes.extend_from_slice(&self.height.to_le_bytes());
        bytes.extend_from_slice(&output_count.to_le_bytes());
        for output in &self.outputs {
            encode_output(&mut bytes, output);
        }
        Ok(bytes)
    }

    /// Returns the canonical coinbase identifier.
    pub fn txid(&self) -> Result<Hash, BlockError> {
        Ok(domain_hash(
            b"pq-pow-blockchain/coinbase/v1",
            &self.encode()?,
        ))
    }
}

/// A block has a dedicated coinbase and a list of ordinary transactions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Block {
    /// Header committed to all block content.
    pub header: BlockHeader,
    /// The one and only miner reward transaction.
    pub coinbase: CoinbaseTransaction,
    /// Non-coinbase transactions in execution order.
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Constructs a block and calculates its Merkle root.
    pub fn new(
        previous_block: Hash,
        height: u64,
        timestamp: u64,
        target: Hash,
        nonce: u64,
        coinbase: CoinbaseTransaction,
        transactions: Vec<Transaction>,
    ) -> Result<Self, BlockError> {
        if coinbase.height != height {
            return Err(BlockError::CoinbaseHeightMismatch {
                expected: height,
                actual: coinbase.height,
            });
        }
        let merkle_root = merkle_root(&coinbase, &transactions)?;
        Ok(Self {
            header: BlockHeader {
                version: 2,
                previous_block,
                merkle_root,
                timestamp,
                nonce,
                target,
            },
            coinbase,
            transactions,
        })
    }

    /// Encodes a block, including its dedicated coinbase field.
    pub fn encode(&self) -> Result<Vec<u8>, BlockError> {
        let coinbase = self.coinbase.encode()?;
        let tx_count =
            u32::try_from(self.transactions.len()).map_err(|_| BlockError::EncodingSizeOverflow)?;
        let mut bytes = Vec::with_capacity(self.encoded_size()?);
        bytes.extend_from_slice(b"BLK2");
        bytes.extend_from_slice(&self.header.encode());
        put_bytes(&mut bytes, &coinbase)?;
        bytes.extend_from_slice(&tx_count.to_le_bytes());
        for transaction in &self.transactions {
            put_bytes(&mut bytes, &transaction.encode()?)?;
        }
        Ok(bytes)
    }

    /// Returns exact encoded size, including all framing bytes.
    pub fn encoded_size(&self) -> Result<usize, BlockError> {
        let coinbase_len = self.coinbase.encode()?.len();
        let mut size = 4usize
            .checked_add(self.header.encode().len())
            .and_then(|n| n.checked_add(4 + coinbase_len + 4))
            .ok_or(BlockError::EncodingSizeOverflow)?;
        for transaction in &self.transactions {
            let transaction_size = transaction.encoded_size()?;
            size = size
                .checked_add(4)
                .and_then(|n| n.checked_add(transaction_size))
                .ok_or(BlockError::EncodingSizeOverflow)?;
        }
        Ok(size)
    }

    /// Hashes the header with RandomX to obtain the block identifier.
    pub fn block_id(&self, randomx: &RandomXEngine) -> Result<Hash, BlockError> {
        self.header.pow_hash(randomx)
    }

    /// Tries successive nonces until the header satisfies its encoded target.
    pub fn mine(&mut self, randomx: &RandomXEngine, max_attempts: u64) -> Result<Hash, BlockError> {
        for _ in 0..max_attempts {
            let hash = self.header.pow_hash(randomx)?;
            if hash_meets_target(&hash, &self.header.target) {
                return Ok(hash);
            }
            self.header.nonce = self
                .header
                .nonce
                .checked_add(1)
                .ok_or(BlockError::NonceExhausted)?;
        }
        Err(BlockError::MiningLimit)
    }
}

/// RandomX CPU-memory-hard hashing engine.
pub struct RandomXEngine {
    vm: RandomXVM,
}

/// Memory configuration for RandomX hashing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RandomXMode {
    /// Use the smaller cache-backed mode, suitable for validating nodes.
    Light,
    /// Allocate the full RandomX dataset for faster mining.
    Full,
}

impl RandomXEngine {
    /// Initializes a light-mode RandomX VM from the chain's agreed seed key.
    pub fn new(key: &[u8]) -> Result<Self, BlockError> {
        Self::new_with_mode(key, RandomXMode::Light)
    }

    /// Initializes a RandomX VM using the requested memory mode.
    pub fn new_with_mode(key: &[u8], mode: RandomXMode) -> Result<Self, BlockError> {
        if key.is_empty() {
            return Err(BlockError::RandomX("RandomX key must not be empty".into()));
        }
        let flags = RandomXFlag::get_recommended_flags();
        let cache = RandomXCache::new(flags, key)
            .map_err(|error| BlockError::RandomX(error.to_string()))?;
        let vm = match mode {
            RandomXMode::Light => RandomXVM::new(flags, Some(cache), None),
            RandomXMode::Full => {
                let dataset = RandomXDataset::new(RandomXFlag::FLAG_DEFAULT, cache, 0)
                    .map_err(|error| BlockError::RandomX(error.to_string()))?;
                RandomXVM::new(flags | RandomXFlag::FLAG_FULL_MEM, None, Some(dataset))
            }
        }
        .map_err(|error| BlockError::RandomX(error.to_string()))?;
        Ok(Self { vm })
    }

    /// Hashes a nonempty message using the initialized RandomX VM.
    pub fn hash(&self, message: &[u8]) -> Result<Hash, BlockError> {
        let digest = self
            .vm
            .calculate_hash(message)
            .map_err(|error| BlockError::RandomX(error.to_string()))?;
        digest
            .try_into()
            .map_err(|_| BlockError::RandomX("RandomX returned a non-32-byte hash".into()))
    }
}

/// Block construction, encoding, and proof-of-work errors.
#[derive(Debug, Error)]
pub enum BlockError {
    /// A transaction could not be encoded.
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    /// A wire-format length or size overflowed its integer representation.
    #[error("block encoding size overflow")]
    EncodingSizeOverflow,
    /// Coinbase height did not match the height supplied to the block builder.
    #[error("coinbase height {actual} does not match block height {expected}")]
    CoinbaseHeightMismatch { expected: u64, actual: u64 },
    /// RandomX initialization or hashing failed.
    #[error("RandomX failure: {0}")]
    RandomX(String),
    /// Nonce counter overflowed before a valid hash was found.
    #[error("RandomX nonce exhausted")]
    NonceExhausted,
    /// No valid nonce was found in the caller's attempt budget.
    #[error("no valid RandomX nonce found within the attempt limit")]
    MiningLimit,
}

/// Compares a hash and target as unsigned big-endian integers.
pub fn hash_meets_target(hash: &Hash, target: &Hash) -> bool {
    hash <= target
}

/// Computes the Merkle root over the coinbase and ordinary transactions.
pub fn merkle_root(
    coinbase: &CoinbaseTransaction,
    transactions: &[Transaction],
) -> Result<Hash, BlockError> {
    let mut level = Vec::with_capacity(transactions.len() + 1);
    level.push(domain_hash(
        b"pq-pow-blockchain/merkle-leaf/v1",
        &coinbase.txid()?,
    ));
    for transaction in transactions {
        level.push(domain_hash(
            b"pq-pow-blockchain/merkle-leaf/v1",
            &transaction.txid()?,
        ));
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            let mut node = [0u8; 64];
            node[..32].copy_from_slice(&pair[0]);
            node[32..].copy_from_slice(right);
            next.push(domain_hash(b"pq-pow-blockchain/merkle-node/v1", &node));
        }
        level = next;
    }
    Ok(level[0])
}

fn encode_output(bytes: &mut Vec<u8>, output: &TxOutput) {
    bytes.push(output.address.suite.wire_id());
    bytes.extend_from_slice(&output.address.public_key_hash);
    bytes.extend_from_slice(&output.amount.to_le_bytes());
}

fn put_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), BlockError> {
    let len = u32::try_from(value.len()).map_err(|_| BlockError::EncodingSizeOverflow)?;
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Address, SignatureSuite};
    use crate::transaction::Transaction;

    fn coinbase(height: u64) -> CoinbaseTransaction {
        CoinbaseTransaction {
            height,
            outputs: vec![TxOutput {
                address: Address {
                    suite: SignatureSuite::MlDsa44,
                    public_key_hash: [1; 32],
                },
                amount: 1,
            }],
        }
    }

    #[test]
    fn coinbase_is_in_the_merkle_root_and_block_encoding() {
        let reward = coinbase(4);
        let block = Block::new([0; 32], 4, 10, DEFAULT_TARGET, 0, reward.clone(), vec![]).unwrap();
        assert_eq!(block.header.merkle_root, merkle_root(&reward, &[]).unwrap());
        assert!(
            block
                .encode()
                .unwrap()
                .windows(4)
                .any(|window| window == b"CB01")
        );
        assert_eq!(block.encoded_size().unwrap(), block.encode().unwrap().len());
        assert_ne!(
            block.header.merkle_root,
            merkle_root(&coinbase(5), &[]).unwrap()
        );
    }

    #[test]
    fn merkle_tree_is_order_sensitive_and_target_is_inclusive() {
        let a = coinbase(1);
        let b = coinbase(2);
        let root_a = merkle_root(&a, &[]).unwrap();
        assert_ne!(root_a, merkle_root(&b, &[]).unwrap());
        assert!(hash_meets_target(&[3; 32], &[3; 32]));
        assert!(hash_meets_target(&[2; 32], &[3; 32]));
        assert!(!hash_meets_target(&[4; 32], &[3; 32]));
    }

    #[test]
    fn header_preimage_commits_to_the_public_network_id() {
        let header = BlockHeader {
            version: 2,
            previous_block: [0; 32],
            merkle_root: [0; 32],
            timestamp: 0,
            nonce: 0,
            target: DEFAULT_TARGET,
        };
        let encoded = header.encode();
        assert_eq!(&encoded[..4], b"HDR2");
        assert_eq!(&encoded[4..36], &*NETWORK_ID);
    }

    #[test]
    fn merkle_root_commits_to_coinbase_and_ordinary_transaction_order() {
        let reward = coinbase(6);
        let recipient = reward.outputs[0];
        let first = Transaction {
            inputs: vec![],
            outputs: vec![TxOutput {
                amount: 1,
                ..recipient
            }],
        };
        let second = Transaction {
            inputs: vec![],
            outputs: vec![TxOutput {
                amount: 2,
                ..recipient
            }],
        };
        let one_tx = merkle_root(&reward, std::slice::from_ref(&first)).unwrap();
        assert_ne!(one_tx, merkle_root(&reward, &[]).unwrap());
        assert_ne!(
            merkle_root(&reward, &[first.clone(), second.clone()]).unwrap(),
            merkle_root(&reward, &[second, first]).unwrap()
        );
    }
}
