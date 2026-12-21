//! UTXO state, difficulty adjustment, and cumulative-work fork choice.

use std::{
    collections::{HashMap, HashSet},
    time::{SystemTime, UNIX_EPOCH},
};

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    block::{
        BLOCK_SUBSIDY, Block, BlockError, CoinbaseTransaction, DEFAULT_TARGET, MAX_BLOCK_SIZE,
        merkle_root,
    },
    crypto::{Address, CryptoError, Hash},
    transaction::{MAX_TRANSACTION_SIZE, OutPoint, Transaction, TransactionError, TxOutput},
};

/// Number of blocks between difficulty adjustments.
pub const DEFAULT_RETARGET_INTERVAL: u64 = 10;
/// Desired duration of each block, in seconds.
pub const DEFAULT_BLOCK_TIME_SECS: u64 = 60;
const WORK_BITS: usize = 256;

/// Consensus rules selected for this prototype network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusParams {
    /// Initial target used for genesis and as the basis for retargets.
    pub target: Hash,
    /// Maximum total encoded block size.
    pub max_block_size: usize,
    /// Maximum encoded ordinary transaction size.
    pub max_transaction_size: usize,
    /// Fixed coinbase subsidy in smallest currency units.
    pub subsidy: u128,
    /// Blocks per difficulty-adjustment interval.
    pub retarget_interval: u64,
    /// Desired seconds per block.
    pub target_block_time_secs: u64,
}

impl Default for ConsensusParams {
    fn default() -> Self {
        Self {
            target: DEFAULT_TARGET,
            max_block_size: MAX_BLOCK_SIZE,
            max_transaction_size: MAX_TRANSACTION_SIZE,
            subsidy: BLOCK_SUBSIDY,
            retarget_interval: DEFAULT_RETARGET_INTERVAL,
            target_block_time_secs: DEFAULT_BLOCK_TIME_SECS,
        }
    }
}

/// One accepted block and the resulting fork-choice metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockAcceptance {
    /// RandomX block identifier.
    pub block_id: Hash,
    /// Height in the accepted block's branch.
    pub height: u64,
    /// Whether this block is currently the best-work tip.
    pub is_best_chain: bool,
    /// Cumulative work through this block.
    pub cumulative_work: BigUint,
}

/// A stored transaction, preserving whether it came from a block's coinbase.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "transaction", rename_all = "snake_case")]
pub enum StoredTransaction {
    /// Regular UTXO transaction.
    Ordinary(Transaction),
    /// Dedicated block reward transaction.
    Coinbase(CoinbaseTransaction),
}

#[derive(Clone, Debug)]
struct BlockNode {
    block: Block,
    parent: Option<Hash>,
    height: u64,
    cumulative_work: BigUint,
    utxos: HashMap<OutPoint, TxOutput>,
}

/// A validated block DAG, its greatest-work canonical chain, and the active UTXO set.
///
/// Every fully validated branch is retained so peers can reorganize to a branch
/// with greater cumulative work. Per-branch UTXO snapshots favor simple,
/// atomic validation over memory efficiency.
#[derive(Clone, Debug)]
pub struct Blockchain {
    params: ConsensusParams,
    utxos: HashMap<OutPoint, TxOutput>,
    blocks: Vec<Block>,
    canonical_ids: Vec<Hash>,
    canonical_transactions: HashSet<Hash>,
    canonical_transaction_heights: HashMap<Hash, u64>,
    tip: Option<Hash>,
    nodes: HashMap<Hash, BlockNode>,
    transaction_index: HashMap<Hash, StoredTransaction>,
}

impl Default for Blockchain {
    fn default() -> Self {
        Self::new(ConsensusParams::default())
    }
}

impl Blockchain {
    /// Creates an empty chain using the supplied network consensus parameters.
    pub fn new(params: ConsensusParams) -> Self {
        Self {
            params,
            utxos: HashMap::new(),
            blocks: Vec::new(),
            canonical_ids: Vec::new(),
            canonical_transactions: HashSet::new(),
            canonical_transaction_heights: HashMap::new(),
            tip: None,
            nodes: HashMap::new(),
            transaction_index: HashMap::new(),
        }
    }

    /// Returns the next height on the current best-work chain.
    pub fn next_height(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Returns the current best-work tip hash, if any.
    pub const fn tip(&self) -> Option<Hash> {
        self.tip
    }

    /// Returns the current best-work cumulative chainwork.
    pub fn cumulative_work(&self) -> BigUint {
        self.tip
            .and_then(|tip| self.nodes.get(&tip))
            .map(|node| node.cumulative_work.clone())
            .unwrap_or_default()
    }

    /// Returns the UTXO associated with an outpoint on the current best chain.
    pub fn utxo(&self, outpoint: &OutPoint) -> Option<&TxOutput> {
        self.utxos.get(outpoint)
    }

    /// Returns the number of unspent outputs on the current best chain.
    pub fn utxo_count(&self) -> usize {
        self.utxos.len()
    }

    /// Returns the canonical best-work blocks in chain order.
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// Returns all fully validated blocks, including side branches.
    pub fn known_block_count(&self) -> usize {
        self.nodes.len()
    }

    /// Looks up a block by its RandomX identifier, including side branches.
    pub fn get_block(&self, block_id: &Hash) -> Option<&Block> {
        self.nodes.get(block_id).map(|node| &node.block)
    }

    /// Looks up transaction or coinbase data by transaction identifier.
    pub fn get_transaction(&self, txid: &Hash) -> Option<&StoredTransaction> {
        self.transaction_index.get(txid)
    }

    /// Whether a transaction is confirmed on the current best-work chain.
    pub fn is_transaction_on_best_chain(&self, txid: &Hash) -> bool {
        self.canonical_transactions.contains(txid)
    }

    /// Returns the canonical-chain confirmation count for a transaction.
    ///
    /// A transaction has one confirmation in the block that contains it.
    /// Transactions outside the current best-work chain have no count.
    pub fn transaction_confirmations(&self, txid: &Hash) -> Option<u64> {
        let height = *self.canonical_transaction_heights.get(txid)?;
        self.next_height().checked_sub(height)
    }

    /// Returns fork-choice metadata for a known block.
    pub fn block_acceptance(&self, block_id: &Hash) -> Option<BlockAcceptance> {
        let node = self.nodes.get(block_id)?;
        Some(BlockAcceptance {
            block_id: *block_id,
            height: node.height,
            is_best_chain: self.tip == Some(*block_id),
            cumulative_work: node.cumulative_work.clone(),
        })
    }

    /// Returns the canonical block identifier at a height.
    pub fn block_id_at_height(&self, height: u64) -> Option<Hash> {
        self.canonical_ids
            .get(usize::try_from(height).ok()?)
            .copied()
    }

    /// Computes the target expected for the next block on the best chain.
    pub fn expected_target_for_next(&self) -> Result<Hash, ChainError> {
        let Some(tip) = self.tip else {
            return Ok(self.params.target);
        };
        let parent = self.nodes.get(&tip).ok_or(ChainError::MissingParent)?;
        let height = parent
            .height
            .checked_add(1)
            .ok_or(ChainError::HeightOverflow)?;
        self.expected_target(Some(parent), height)
    }

    /// Validates and stores a block. It may become the canonical tip, or remain
    /// as a valid side branch until that branch has the most cumulative work.
    ///
    /// Timestamps may equal their parent's timestamp but may not be in the
    /// future relative to this node's system clock.
    pub fn append(
        &mut self,
        block: Block,
        randomx: &crate::block::RandomXEngine,
    ) -> Result<BlockAcceptance, ChainError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ChainError::SystemClock)?
            .as_secs();
        self.append_at(block, randomx, now)
    }

    fn append_at(
        &mut self,
        block: Block,
        randomx: &crate::block::RandomXEngine,
        now: u64,
    ) -> Result<BlockAcceptance, ChainError> {
        let parent_id = if block.header.previous_block == [0; 32] {
            None
        } else {
            Some(block.header.previous_block)
        };
        let parent = match parent_id {
            Some(id) => Some(self.nodes.get(&id).ok_or(ChainError::MissingParent)?),
            None => None,
        };
        let height = match parent {
            Some(node) => node
                .height
                .checked_add(1)
                .ok_or(ChainError::HeightOverflow)?,
            None => 0,
        };

        if let Some(parent) = parent
            && block.header.timestamp < parent.block.header.timestamp
        {
            return Err(ChainError::TimestampBeforeParent);
        }
        if block.header.timestamp > now {
            return Err(ChainError::FutureTimestamp {
                timestamp: block.header.timestamp,
                now,
            });
        }
        if block.header.version != 2 {
            return Err(ChainError::UnsupportedBlockVersion(block.header.version));
        }
        if block.coinbase.height != height {
            return Err(ChainError::WrongCoinbaseHeight {
                expected: height,
                actual: block.coinbase.height,
            });
        }
        let expected_target = self.expected_target(parent, height)?;
        if block.header.target != expected_target {
            return Err(ChainError::WrongTarget {
                expected: expected_target,
                actual: block.header.target,
            });
        }
        let size = block.encoded_size()?;
        if size > self.params.max_block_size {
            return Err(ChainError::BlockTooLarge {
                actual: size,
                limit: self.params.max_block_size,
            });
        }
        let block_id = block.block_id(randomx)?;
        if self.nodes.contains_key(&block_id) {
            return Err(ChainError::DuplicateBlock);
        }
        if !crate::block::hash_meets_target(&block_id, &block.header.target) {
            return Err(ChainError::InsufficientProofOfWork);
        }
        validate_outputs(&block.coinbase.outputs)?;
        let coinbase_amount = sum_outputs(&block.coinbase.outputs)?;

        let expected_merkle = merkle_root(&block.coinbase, &block.transactions)?;
        if block.header.merkle_root != expected_merkle {
            return Err(ChainError::InvalidMerkleRoot);
        }

        let mut next_utxos = parent.map(|node| node.utxos.clone()).unwrap_or_default();
        let mut seen_txids = HashSet::with_capacity(block.transactions.len() + 1);
        let mut total_fees = 0u128;
        let coinbase_id = block.coinbase.txid()?;
        seen_txids.insert(coinbase_id);
        for transaction in &block.transactions {
            let txid = transaction.txid()?;
            if !seen_txids.insert(txid) {
                return Err(ChainError::DuplicateTransaction);
            }
            let fee = apply_transaction(
                transaction,
                txid,
                &mut next_utxos,
                self.params.max_transaction_size,
            )?;
            total_fees = total_fees
                .checked_add(fee)
                .ok_or(ChainError::AmountOverflow)?;
        }
        let maximum_coinbase = self
            .params
            .subsidy
            .checked_add(total_fees)
            .ok_or(ChainError::AmountOverflow)?;
        if coinbase_amount != maximum_coinbase {
            return Err(ChainError::WrongCoinbaseAmount {
                expected: maximum_coinbase,
                actual: coinbase_amount,
            });
        }
        add_outputs(coinbase_id, &block.coinbase.outputs, &mut next_utxos)?;

        let block_work = work_for_target(&block.header.target);
        let cumulative_work = parent
            .map(|node| &node.cumulative_work + &block_work)
            .unwrap_or(block_work);
        for transaction in &block.transactions {
            self.transaction_index.insert(
                transaction.txid()?,
                StoredTransaction::Ordinary(transaction.clone()),
            );
        }
        self.transaction_index.insert(
            coinbase_id,
            StoredTransaction::Coinbase(block.coinbase.clone()),
        );
        self.nodes.insert(
            block_id,
            BlockNode {
                block,
                parent: parent_id,
                height,
                cumulative_work: cumulative_work.clone(),
                utxos: next_utxos,
            },
        );

        let current_work = self.cumulative_work();
        let becomes_best = cumulative_work > current_work;
        if becomes_best {
            self.select_best_tip(block_id)?;
        }
        Ok(BlockAcceptance {
            block_id,
            height,
            is_best_chain: self.tip == Some(block_id),
            cumulative_work,
        })
    }

    /// Validates a potential mempool transaction against the current UTXO set
    /// without committing any state changes.
    pub fn validate_transaction(&self, transaction: &Transaction) -> Result<Hash, ChainError> {
        self.validate_transaction_with_fee(transaction)
            .map(|(txid, _, _)| txid)
    }

    /// Validates a transaction and returns its ID, fee, and serialized size.
    pub fn validate_transaction_with_fee(
        &self,
        transaction: &Transaction,
    ) -> Result<(Hash, u128, usize), ChainError> {
        let txid = transaction.txid()?;
        let size = transaction.encoded_size()?;
        let mut utxos = self.utxos.clone();
        let fee = apply_transaction(
            transaction,
            txid,
            &mut utxos,
            self.params.max_transaction_size,
        )?;
        Ok((txid, fee, size))
    }

    fn expected_target(
        &self,
        parent: Option<&BlockNode>,
        next_height: u64,
    ) -> Result<Hash, ChainError> {
        let Some(parent) = parent else {
            return Ok(self.params.target);
        };
        if self.params.retarget_interval == 0 || self.params.target_block_time_secs == 0 {
            return Err(ChainError::InvalidConsensusParams);
        }
        if !next_height.is_multiple_of(self.params.retarget_interval) {
            return Ok(parent.block.header.target);
        }

        let first_height = next_height
            .checked_sub(self.params.retarget_interval)
            .ok_or(ChainError::InvalidConsensusParams)?;
        let first = self.ancestor_at(parent, first_height)?;
        let expected_span = self
            .params
            .retarget_interval
            .checked_mul(self.params.target_block_time_secs)
            .ok_or(ChainError::InvalidConsensusParams)?;
        let actual_span = parent
            .block
            .header
            .timestamp
            .saturating_sub(first.block.header.timestamp);
        retarget_target(parent.block.header.target, actual_span, expected_span)
    }

    fn ancestor_at<'a>(
        &'a self,
        mut node: &'a BlockNode,
        height: u64,
    ) -> Result<&'a BlockNode, ChainError> {
        while node.height > height {
            let parent = node.parent.ok_or(ChainError::MissingParent)?;
            node = self.nodes.get(&parent).ok_or(ChainError::MissingParent)?;
        }
        if node.height != height {
            return Err(ChainError::MissingParent);
        }
        Ok(node)
    }

    fn select_best_tip(&mut self, tip: Hash) -> Result<(), ChainError> {
        let next_utxos = self
            .nodes
            .get(&tip)
            .ok_or(ChainError::MissingParent)?
            .utxos
            .clone();
        let mut path = Vec::new();
        let mut canonical_ids = Vec::new();
        let mut canonical_transactions = HashSet::new();
        let mut canonical_transaction_heights = HashMap::new();
        let mut cursor = Some(tip);
        while let Some(id) = cursor {
            let node = self.nodes.get(&id).ok_or(ChainError::MissingParent)?;
            path.push(node.block.clone());
            canonical_ids.push(id);
            let coinbase_id = node.block.coinbase.txid()?;
            canonical_transactions.insert(coinbase_id);
            canonical_transaction_heights.insert(coinbase_id, node.height);
            for transaction in &node.block.transactions {
                let txid = transaction.txid()?;
                canonical_transactions.insert(txid);
                canonical_transaction_heights.insert(txid, node.height);
            }
            cursor = node.parent;
        }
        path.reverse();
        canonical_ids.reverse();
        self.utxos = next_utxos;
        self.blocks = path;
        self.canonical_ids = canonical_ids;
        self.canonical_transactions = canonical_transactions;
        self.canonical_transaction_heights = canonical_transaction_heights;
        self.tip = Some(tip);
        Ok(())
    }
}

fn work_for_target(target: &Hash) -> BigUint {
    let target_value = BigUint::from_bytes_be(target);
    let numerator = BigUint::from(1u8) << WORK_BITS;
    numerator / (target_value + BigUint::from(1u8))
}

fn target_from_biguint(target: BigUint) -> Result<Hash, ChainError> {
    let bytes = target.to_bytes_be();
    if bytes.len() > 32 {
        return Err(ChainError::InvalidTarget);
    }
    let mut result = [0u8; 32];
    result[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(result)
}

/// Validates the transaction against a UTXO set and applies it to that set.
fn apply_transaction(
    transaction: &Transaction,
    txid: Hash,
    utxos: &mut HashMap<OutPoint, TxOutput>,
    max_size: usize,
) -> Result<u128, ChainError> {
    if transaction.inputs.is_empty() {
        return Err(ChainError::EmptyTransaction);
    }
    if transaction.outputs.is_empty() {
        return Err(ChainError::EmptyOutputs);
    }
    let size = transaction.encoded_size()?;
    if size > max_size {
        return Err(ChainError::TransactionTooLarge {
            actual: size,
            limit: max_size,
        });
    }
    validate_outputs(&transaction.outputs)?;
    transaction.verify_signatures()?;

    let mut seen_inputs = HashSet::with_capacity(transaction.inputs.len());
    let mut input_value = 0u128;
    for input in &transaction.inputs {
        if !seen_inputs.insert(input.previous_output) {
            return Err(ChainError::DuplicateInput);
        }
        let previous = utxos
            .get(&input.previous_output)
            .ok_or(ChainError::MissingInput)?;
        if previous.address.suite != input.suite
            || Address::from_public_key(input.suite, &input.public_key) != previous.address
        {
            return Err(ChainError::PublicKeyHashMismatch);
        }
        input_value = input_value
            .checked_add(previous.amount)
            .ok_or(ChainError::AmountOverflow)?;
    }
    let output_value = sum_outputs(&transaction.outputs)?;
    if output_value > input_value {
        return Err(ChainError::InsufficientInputValue {
            inputs: input_value,
            outputs: output_value,
        });
    }

    for input in &transaction.inputs {
        utxos.remove(&input.previous_output);
    }
    add_outputs(txid, &transaction.outputs, utxos)?;
    Ok(input_value - output_value)
}

fn add_outputs(
    txid: Hash,
    outputs: &[TxOutput],
    utxos: &mut HashMap<OutPoint, TxOutput>,
) -> Result<(), ChainError> {
    for (index, output) in outputs.iter().enumerate() {
        let output_index = u32::try_from(index).map_err(|_| ChainError::AmountOverflow)?;
        let outpoint = OutPoint {
            transaction_id: txid,
            output_index,
        };
        if utxos.insert(outpoint, *output).is_some() {
            return Err(ChainError::DuplicateOutput);
        }
    }
    Ok(())
}

fn validate_outputs(outputs: &[TxOutput]) -> Result<(), ChainError> {
    if outputs.is_empty() {
        return Err(ChainError::EmptyOutputs);
    }
    for output in outputs {
        if !output.address.suite.is_standardized() {
            return Err(ChainError::UnsupportedSignatureSuite(output.address.suite));
        }
        if output.amount == 0 {
            return Err(ChainError::ZeroValueOutput);
        }
    }
    sum_outputs(outputs)?;
    Ok(())
}

fn sum_outputs(outputs: &[TxOutput]) -> Result<u128, ChainError> {
    outputs.iter().try_fold(0u128, |sum, output| {
        sum.checked_add(output.amount)
            .ok_or(ChainError::AmountOverflow)
    })
}

fn retarget_target(
    old_target: Hash,
    actual_span: u64,
    expected_span: u64,
) -> Result<Hash, ChainError> {
    if expected_span == 0 {
        return Err(ChainError::InvalidConsensusParams);
    }
    let minimum = (expected_span / 4).max(1);
    let maximum = expected_span
        .checked_mul(4)
        .ok_or(ChainError::InvalidConsensusParams)?;
    let bounded_span = actual_span.clamp(minimum, maximum);
    let old_target = BigUint::from_bytes_be(&old_target);
    let adjusted = (old_target * BigUint::from(bounded_span) / BigUint::from(expected_span))
        .max(BigUint::from(1u8));
    let maximum_target = (BigUint::from(1u8) << WORK_BITS) - BigUint::from(1u8);
    target_from_biguint(adjusted.min(maximum_target))
}

/// Consensus block validation errors.
#[derive(Debug, Error)]
pub enum ChainError {
    /// Block or transaction wire encoding failed.
    #[error(transparent)]
    Block(#[from] BlockError),
    /// Transaction encoding failed.
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    /// A transaction signature did not verify.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The block's parent has not been validated locally.
    #[error("block parent is unknown")]
    MissingParent,
    /// The block timestamp is earlier than the parent timestamp.
    #[error("block timestamp is earlier than its parent's timestamp")]
    TimestampBeforeParent,
    /// The timestamp is later than the current wall clock.
    #[error("block timestamp {timestamp} is later than current time {now}")]
    FutureTimestamp { timestamp: u64, now: u64 },
    /// The system clock is earlier than the Unix epoch.
    #[error("system clock cannot be represented as Unix time")]
    SystemClock,
    /// The format version is not supported.
    #[error("unsupported block version {0}")]
    UnsupportedBlockVersion(u16),
    /// Coinbase height did not match the branch height.
    #[error("coinbase height {actual} does not match expected height {expected}")]
    WrongCoinbaseHeight { expected: u64, actual: u64 },
    /// Header target did not match the difficulty schedule.
    #[error("wrong target; expected {expected:02x?}, got {actual:02x?}")]
    WrongTarget { expected: Hash, actual: Hash },
    /// The configured adjustment interval or time span is invalid.
    #[error("invalid consensus difficulty parameters")]
    InvalidConsensusParams,
    /// The computed target cannot be represented in 256 bits.
    #[error("invalid proof-of-work target")]
    InvalidTarget,
    /// Block height arithmetic overflowed.
    #[error("block height overflow")]
    HeightOverflow,
    /// The block identifier is already known.
    #[error("duplicate block")]
    DuplicateBlock,
    /// Claimed proof-of-work did not meet its target.
    #[error("block hash does not meet its proof-of-work target")]
    InsufficientProofOfWork,
    /// Block exceeds the fixed encoded-size limit.
    #[error("block size {actual} exceeds limit {limit}")]
    BlockTooLarge { actual: usize, limit: usize },
    /// Coinbase does not claim exactly the subsidy plus included transaction fees.
    #[error("coinbase amount {actual} does not equal expected reward {expected}")]
    WrongCoinbaseAmount { expected: u128, actual: u128 },
    /// Merkle root does not match the block transactions.
    #[error("invalid transaction Merkle root")]
    InvalidMerkleRoot,
    /// A transaction identifier is repeated in a block.
    #[error("duplicate transaction identifier")]
    DuplicateTransaction,
    /// A transaction has no inputs.
    #[error("ordinary transactions must have at least one input")]
    EmptyTransaction,
    /// A transaction or coinbase has no spendable outputs.
    #[error("transaction must have at least one output")]
    EmptyOutputs,
    /// A transaction exceeds the fixed size limit.
    #[error("transaction size {actual} exceeds limit {limit}")]
    TransactionTooLarge { actual: usize, limit: usize },
    /// An input is repeated in one transaction.
    #[error("transaction contains a duplicate input")]
    DuplicateInput,
    /// A referenced output is unknown or already spent.
    #[error("transaction references a missing or spent output")]
    MissingInput,
    /// Input public key does not hash to the previous output's address.
    #[error("input public key does not match the previous output address")]
    PublicKeyHashMismatch,
    /// The public testnet only accepts NIST-standardized PQ signature suites.
    #[error("signature suite {0:?} is not enabled on this network")]
    UnsupportedSignatureSuite(crate::crypto::SignatureSuite),
    /// Outputs exceed the value of inputs.
    #[error("input value {inputs} is less than output value {outputs}")]
    InsufficientInputValue { inputs: u128, outputs: u128 },
    /// An output has a zero amount.
    #[error("zero-value outputs are not allowed")]
    ZeroValueOutput,
    /// Amount summation or output index overflowed.
    #[error("amount or output index overflow")]
    AmountOverflow,
    /// A new output would collide with an existing outpoint.
    #[error("duplicate UTXO outpoint")]
    DuplicateOutput,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block::{CoinbaseTransaction, RandomXEngine},
        crypto::{KeyPair, SignatureSuite},
        transaction::{OutPoint, TxOutput},
    };

    #[test]
    fn appending_block_updates_chain_tip_and_utxos() {
        let randomx = RandomXEngine::new(crate::block::RANDOMX_KEY).unwrap();
        let miner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let coinbase = CoinbaseTransaction {
            height: 0,
            outputs: vec![TxOutput {
                address: miner.address(),
                amount: BLOCK_SUBSIDY,
            }],
        };
        let mut block = Block::new([0; 32], 0, 1, [0xff; 32], 0, coinbase, vec![]).unwrap();
        block.mine(&randomx, 1).unwrap();

        let mut chain = Blockchain::new(ConsensusParams {
            target: [0xff; 32],
            ..ConsensusParams::default()
        });
        let accepted = chain.append_at(block, &randomx, 1).unwrap();
        assert_eq!(chain.tip(), Some(accepted.block_id));
        assert!(accepted.is_best_chain);
        assert_eq!(chain.next_height(), 1);
        assert_eq!(chain.utxo_count(), 1);
        let coinbase_id = chain.blocks()[0].coinbase.txid().unwrap();
        assert_eq!(chain.transaction_confirmations(&coinbase_id), Some(1));
        assert!(matches!(
            chain.get_transaction(&coinbase_id),
            Some(StoredTransaction::Coinbase(_))
        ));
        let make_child = |parent, nonce, timestamp| {
            Block::new(
                parent,
                1,
                timestamp,
                [0xff; 32],
                nonce,
                CoinbaseTransaction {
                    height: 1,
                    outputs: vec![TxOutput {
                        address: miner.address(),
                        amount: BLOCK_SUBSIDY,
                    }],
                },
                vec![],
            )
            .unwrap()
        };
        let mut future = make_child(accepted.block_id, 0, 2);
        future.mine(&randomx, 1).unwrap();
        assert!(matches!(
            chain.append_at(future, &randomx, 1),
            Err(ChainError::FutureTimestamp { .. })
        ));

        let mut first_fork = make_child(accepted.block_id, 1, 1);
        first_fork.mine(&randomx, 1).unwrap();
        let first_fork_id = first_fork.block_id(&randomx).unwrap();
        chain.append_at(first_fork, &randomx, 1).unwrap();
        let mut second_fork = make_child(accepted.block_id, 2, 1);
        second_fork.mine(&randomx, 1).unwrap();
        let second_fork_id = second_fork.block_id(&randomx).unwrap();
        chain.append_at(second_fork, &randomx, 1).unwrap();
        assert_eq!(chain.known_block_count(), 3);

        let winning_parent = chain.tip().unwrap();
        let losing_parent = if winning_parent == first_fork_id {
            second_fork_id
        } else {
            first_fork_id
        };
        let mut winning_child = Block::new(
            losing_parent,
            2,
            1,
            [0xff; 32],
            3,
            CoinbaseTransaction {
                height: 2,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        let winning_child_coinbase_id = winning_child.coinbase.txid().unwrap();
        winning_child.mine(&randomx, 1).unwrap();
        let winning_child_id = winning_child.block_id(&randomx).unwrap();
        let result = chain.append_at(winning_child, &randomx, 1).unwrap();
        assert!(result.is_best_chain);
        assert_eq!(chain.tip(), Some(winning_child_id));
        assert_eq!(chain.blocks().len(), 3);
        assert_eq!(chain.transaction_confirmations(&coinbase_id), Some(3));
        assert_eq!(
            chain.transaction_confirmations(&winning_child_coinbase_id),
            Some(1)
        );
        assert_eq!(
            chain.utxo(&OutPoint {
                transaction_id: coinbase_id,
                output_index: 0,
            }),
            Some(&TxOutput {
                address: miner.address(),
                amount: BLOCK_SUBSIDY
            })
        );

        let mut competing_roots = Blockchain::new(ConsensusParams {
            target: [0xff; 32],
            ..ConsensusParams::default()
        });
        let first_miner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let second_miner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let mut first_root = Block::new(
            [0; 32],
            0,
            1,
            [0xff; 32],
            4,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![TxOutput {
                    address: first_miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        first_root.mine(&randomx, 1).unwrap();
        let first_root_id = first_root.block_id(&randomx).unwrap();
        competing_roots.append_at(first_root, &randomx, 1).unwrap();
        let mut second_root = Block::new(
            [0; 32],
            0,
            1,
            [0xff; 32],
            5,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![TxOutput {
                    address: second_miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        second_root.mine(&randomx, 1).unwrap();
        let second_root_id = second_root.block_id(&randomx).unwrap();
        competing_roots.append_at(second_root, &randomx, 1).unwrap();
        assert_eq!(competing_roots.known_block_count(), 2);
        assert_eq!(competing_roots.tip(), Some(first_root_id));

        let lower_work_root = if competing_roots.tip() == Some(first_root_id) {
            second_root_id
        } else {
            first_root_id
        };
        let mut higher_work_child = Block::new(
            lower_work_root,
            1,
            1,
            [0xff; 32],
            6,
            CoinbaseTransaction {
                height: 1,
                outputs: vec![TxOutput {
                    address: second_miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        higher_work_child.mine(&randomx, 1).unwrap();
        let higher_work_id = higher_work_child.block_id(&randomx).unwrap();
        let result = competing_roots
            .append_at(higher_work_child, &randomx, 1)
            .unwrap();
        assert!(result.is_best_chain);
        assert_eq!(competing_roots.tip(), Some(higher_work_id));
        assert_eq!(competing_roots.blocks().len(), 2);
    }

    #[test]
    fn coinbase_claims_the_subsidy_and_all_transaction_fees() {
        let randomx = RandomXEngine::new(crate::block::RANDOMX_KEY).unwrap();
        let owner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let miner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let mut chain = Blockchain::new(ConsensusParams {
            target: [0xff; 32],
            ..ConsensusParams::default()
        });
        let mut genesis = Block::new(
            [0; 32],
            0,
            1,
            [0xff; 32],
            0,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![TxOutput {
                    address: owner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        genesis.mine(&randomx, 1).unwrap();
        let genesis_id = genesis.block_id(&randomx).unwrap();
        let genesis_coinbase_id = genesis.coinbase.txid().unwrap();
        chain.append_at(genesis, &randomx, 1).unwrap();

        let fee = 7;
        let transaction = Transaction::sign(
            &[OutPoint {
                transaction_id: genesis_coinbase_id,
                output_index: 0,
            }],
            vec![TxOutput {
                address: owner.address(),
                amount: BLOCK_SUBSIDY - fee,
            }],
            &[&owner],
        )
        .unwrap();
        let expected_reward = BLOCK_SUBSIDY + fee;
        let mut paying_block = Block::new(
            genesis_id,
            1,
            1,
            [0xff; 32],
            1,
            CoinbaseTransaction {
                height: 1,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: expected_reward,
                }],
            },
            vec![transaction.clone()],
        )
        .unwrap();
        paying_block.mine(&randomx, 1).unwrap();
        let paying_block_id = paying_block.block_id(&randomx).unwrap();
        let paying_coinbase_id = paying_block.coinbase.txid().unwrap();
        chain.append_at(paying_block, &randomx, 1).unwrap();
        assert_eq!(
            chain.utxo(&OutPoint {
                transaction_id: paying_coinbase_id,
                output_index: 0,
            }),
            Some(&TxOutput {
                address: miner.address(),
                amount: expected_reward,
            })
        );

        let mut underclaim = Block::new(
            genesis_id,
            1,
            1,
            [0xff; 32],
            2,
            CoinbaseTransaction {
                height: 1,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![transaction],
        )
        .unwrap();
        underclaim.mine(&randomx, 1).unwrap();
        assert!(matches!(
            chain.append_at(underclaim, &randomx, 1),
            Err(ChainError::WrongCoinbaseAmount {
                expected,
                actual: BLOCK_SUBSIDY
            }) if expected == expected_reward
        ));
        assert_eq!(chain.tip(), Some(paying_block_id));
    }

    #[test]
    fn retarget_clamps_to_a_quarter_or_four_times() {
        let initial = [0x40; 32];
        let expected_span = 600;
        assert_eq!(
            retarget_target(initial, 0, expected_span).unwrap(),
            retarget_target(initial, expected_span / 4, expected_span).unwrap()
        );
        assert_eq!(
            retarget_target(initial, expected_span * 100, expected_span).unwrap(),
            retarget_target(initial, expected_span * 4, expected_span).unwrap()
        );
        assert_eq!(
            retarget_target(initial, expected_span, expected_span).unwrap(),
            initial
        );
    }

    #[test]
    fn retarget_uses_the_previous_adjustment_window() {
        let target = [0xff; 32];
        let mut chain = Blockchain::new(ConsensusParams {
            target,
            retarget_interval: 2,
            target_block_time_secs: 60,
            ..ConsensusParams::default()
        });
        for height in 0..2u64 {
            let id = [(height + 1) as u8; 32];
            let parent = (height > 0).then_some([height as u8; 32]);
            chain.nodes.insert(
                id,
                BlockNode {
                    block: Block {
                        header: crate::block::BlockHeader {
                            version: 1,
                            previous_block: parent.unwrap_or([0; 32]),
                            merkle_root: [0; 32],
                            timestamp: 100 + height * 30,
                            nonce: 0,
                            target,
                        },
                        coinbase: CoinbaseTransaction {
                            height,
                            outputs: vec![],
                        },
                        transactions: vec![],
                    },
                    parent,
                    height,
                    cumulative_work: BigUint::from(height + 1),
                    utxos: HashMap::new(),
                },
            );
        }
        let parent = chain.nodes.get(&[2; 32]).unwrap();
        assert_eq!(
            chain.expected_target(Some(parent), 2).unwrap(),
            retarget_target(target, 30, 120).unwrap()
        );
    }

    #[test]
    fn transaction_spends_are_atomic_and_enforce_ownership_and_value() {
        let keys = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let outpoint = OutPoint {
            transaction_id: [3; 32],
            output_index: 0,
        };
        let mut utxos = HashMap::from([(
            outpoint,
            TxOutput {
                address: keys.address(),
                amount: 10,
            },
        )]);
        let tx = Transaction::sign(
            &[outpoint],
            vec![TxOutput {
                address: keys.address(),
                amount: 9,
            }],
            &[&keys],
        )
        .unwrap();
        let txid = tx.txid().unwrap();
        let fee = apply_transaction(&tx, txid, &mut utxos, MAX_TRANSACTION_SIZE).unwrap();
        assert_eq!(fee, 1);
        assert!(!utxos.contains_key(&outpoint));
        assert_eq!(
            utxos.get(&OutPoint {
                transaction_id: txid,
                output_index: 0
            }),
            Some(&tx.outputs[0])
        );

        let mut wrong_owner = HashMap::from([(
            outpoint,
            TxOutput {
                address: Address {
                    suite: SignatureSuite::MlDsa44,
                    public_key_hash: [9; 32],
                },
                amount: 10,
            },
        )]);
        assert!(matches!(
            apply_transaction(&tx, txid, &mut wrong_owner, MAX_TRANSACTION_SIZE),
            Err(ChainError::PublicKeyHashMismatch)
        ));
        assert_eq!(wrong_owner.len(), 1);

        let too_much = Transaction::sign(
            &[outpoint],
            vec![TxOutput {
                address: keys.address(),
                amount: 11,
            }],
            &[&keys],
        )
        .unwrap();
        let mut state = HashMap::from([(
            outpoint,
            TxOutput {
                address: keys.address(),
                amount: 10,
            },
        )]);
        assert!(matches!(
            apply_transaction(
                &too_much,
                too_much.txid().unwrap(),
                &mut state,
                MAX_TRANSACTION_SIZE
            ),
            Err(ChainError::InsufficientInputValue { .. })
        ));
        assert!(state.contains_key(&outpoint));
        assert!(matches!(
            validate_outputs(&[TxOutput {
                address: Address {
                    suite: SignatureSuite::Dilithium2,
                    public_key_hash: [1; 32],
                },
                amount: 1,
            }]),
            Err(ChainError::UnsupportedSignatureSuite(
                SignatureSuite::Dilithium2
            ))
        ));
    }

    #[test]
    fn duplicate_and_missing_inputs_are_rejected() {
        let keys = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let outpoint = OutPoint {
            transaction_id: [4; 32],
            output_index: 0,
        };
        let tx = Transaction::sign(
            &[outpoint, outpoint],
            vec![TxOutput {
                address: keys.address(),
                amount: 1,
            }],
            &[&keys, &keys],
        )
        .unwrap();
        let mut state = HashMap::from([(
            outpoint,
            TxOutput {
                address: keys.address(),
                amount: 2,
            },
        )]);
        assert!(matches!(
            apply_transaction(&tx, tx.txid().unwrap(), &mut state, MAX_TRANSACTION_SIZE),
            Err(ChainError::DuplicateInput)
        ));
        assert_eq!(state.len(), 1);
        assert!(matches!(
            apply_transaction(
                &tx,
                tx.txid().unwrap(),
                &mut HashMap::new(),
                MAX_TRANSACTION_SIZE
            ),
            Err(ChainError::MissingInput)
        ));
    }

    #[test]
    fn transaction_size_and_amount_limits_are_enforced() {
        let oversized = Transaction {
            inputs: vec![crate::transaction::TxInput {
                previous_output: OutPoint {
                    transaction_id: [5; 32],
                    output_index: 0,
                },
                suite: SignatureSuite::MlDsa44,
                public_key: vec![],
                signature: vec![0; MAX_TRANSACTION_SIZE],
            }],
            outputs: vec![TxOutput {
                address: Address {
                    suite: SignatureSuite::MlDsa44,
                    public_key_hash: [1; 32],
                },
                amount: 1,
            }],
        };
        assert!(matches!(
            apply_transaction(
                &oversized,
                [0; 32],
                &mut HashMap::new(),
                MAX_TRANSACTION_SIZE
            ),
            Err(ChainError::TransactionTooLarge { .. })
        ));

        assert!(matches!(
            validate_outputs(&[TxOutput {
                address: Address {
                    suite: SignatureSuite::MlDsa44,
                    public_key_hash: [1; 32],
                },
                amount: 0
            }]),
            Err(ChainError::ZeroValueOutput)
        ));
        let base = TxOutput {
            address: Address {
                suite: SignatureSuite::MlDsa44,
                public_key_hash: [1; 32],
            },
            amount: u128::MAX,
        };
        assert!(matches!(
            sum_outputs(&[base, TxOutput { amount: 1, ..base }]),
            Err(ChainError::AmountOverflow)
        ));
    }
}
