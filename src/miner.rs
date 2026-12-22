//! Solo-mining support for block-template clients.
//!
//! A node supplies consensus fields and fee-ranked transaction candidates. The
//! miner chooses a subset, asks a payout provider for coinbase outputs, builds
//! the Merkle commitment, and searches nonces. Nodes still validate submitted
//! blocks independently.

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use thiserror::Error;

use crate::{
    block::{
        BLOCK_SUBSIDY, Block, BlockError, CoinbaseTransaction, MAX_BLOCK_SIZE, NETWORK_ID,
        RANDOMX_KEY, RandomXEngine, RandomXMode, hash_meets_target,
    },
    crypto::{Address, Hash},
    p2p::{BlockTemplate, Message, P2pClient, P2pError},
    transaction::{TransactionError, TxOutput},
};

/// Maximum worker count accepted by the miner.
pub const MAX_MINER_THREADS: usize = 64;

/// Supplies exact coinbase outputs for the reward selected by the miner.
pub trait PayoutProvider: Send + Sync {
    /// Returns positive, standardized-address outputs summing to `total_reward`.
    fn outputs_for_reward(&self, total_reward: u128) -> Result<Vec<TxOutput>, MinerError>;
}

/// Splits the reward across configured addresses using relative integer weights.
#[derive(Clone, Debug)]
pub struct WeightedPayoutProvider {
    payouts: Vec<(Address, u64)>,
    total_weight: u64,
}

impl WeightedPayoutProvider {
    /// Creates a payout policy. Every address must be unique and every weight positive.
    pub fn new(payouts: Vec<(Address, u64)>) -> Result<Self, MinerError> {
        if payouts.is_empty() {
            return Err(MinerError::InvalidPayout(
                "at least one payout address is required".into(),
            ));
        }
        let mut addresses = HashSet::with_capacity(payouts.len());
        let mut total_weight = 0u64;
        for (address, weight) in &payouts {
            if !address.suite.is_standardized() {
                return Err(MinerError::InvalidPayout(
                    "payout address uses a non-standard signature suite".into(),
                ));
            }
            if *weight == 0 || !addresses.insert(*address) {
                return Err(MinerError::InvalidPayout(
                    "payout weights must be positive and addresses unique".into(),
                ));
            }
            total_weight = total_weight
                .checked_add(*weight)
                .ok_or_else(|| MinerError::InvalidPayout("payout weight overflow".into()))?;
        }
        Ok(Self {
            payouts,
            total_weight,
        })
    }
}

impl PayoutProvider for WeightedPayoutProvider {
    fn outputs_for_reward(&self, total_reward: u128) -> Result<Vec<TxOutput>, MinerError> {
        let divisor = u128::from(self.total_weight);
        let whole = total_reward / divisor;
        let remainder = total_reward % divisor;
        let mut outputs = Vec::with_capacity(self.payouts.len());
        let mut allocated = 0u128;
        for (address, weight) in &self.payouts {
            let weight = u128::from(*weight);
            let amount = whole
                .checked_mul(weight)
                .and_then(|share| {
                    remainder
                        .checked_mul(weight)
                        .map(|fraction| share + fraction / divisor)
                })
                .ok_or_else(|| MinerError::InvalidPayout("payout amount overflow".into()))?;
            allocated = allocated
                .checked_add(amount)
                .ok_or_else(|| MinerError::InvalidPayout("payout amount overflow".into()))?;
            outputs.push(TxOutput {
                address: *address,
                amount,
            });
        }
        let mut unallocated = total_reward
            .checked_sub(allocated)
            .ok_or_else(|| MinerError::InvalidPayout("payout allocation overflow".into()))?;
        for output in &mut outputs {
            if unallocated == 0 {
                break;
            }
            output.amount += 1;
            unallocated -= 1;
        }
        if unallocated != 0 || outputs.iter().any(|output| output.amount == 0) {
            return Err(MinerError::InvalidPayout(
                "reward is too small to pay every configured address".into(),
            ));
        }
        Ok(outputs)
    }
}

/// Builds a valid candidate block from a node's template and payout policy.
///
/// Candidates are considered in the node's fee-rate order. Transactions that
/// do not fit after accounting for the actual coinbase are omitted.
pub fn build_candidate_block(
    template: &BlockTemplate,
    payout: &dyn PayoutProvider,
) -> Result<Block, MinerError> {
    if template.network_id != *NETWORK_ID {
        return Err(MinerError::NetworkMismatch {
            expected: *NETWORK_ID,
            actual: template.network_id,
        });
    }
    if template.subsidy != BLOCK_SUBSIDY {
        return Err(MinerError::InvalidTemplate(format!(
            "template subsidy {} does not match local subsidy {BLOCK_SUBSIDY}",
            template.subsidy
        )));
    }
    if (template.height == 0) != (template.previous_block == [0; 32]) {
        return Err(MinerError::InvalidTemplate(
            "height and parent identifier disagree".into(),
        ));
    }
    let max_size = usize::try_from(template.max_block_size)
        .unwrap_or(usize::MAX)
        .min(MAX_BLOCK_SIZE);
    if max_size == 0 {
        return Err(MinerError::InvalidTemplate(
            "block size limit must be positive".into(),
        ));
    }

    let mut selected = Vec::new();
    let mut total_fees = 0u128;
    let mut seen_txids = HashSet::with_capacity(template.candidates.len());
    let mut candidate = make_candidate(template, payout, &selected, total_fees)?;
    if candidate.encoded_size()? > max_size {
        return Err(MinerError::InvalidPayout(
            "coinbase alone exceeds the block size limit".into(),
        ));
    }

    for offered in &template.candidates {
        if !seen_txids.insert(offered.txid) {
            return Err(MinerError::InvalidTemplate(
                "template contains a duplicate transaction ID".into(),
            ));
        }
        if offered.transaction.txid()? != offered.txid {
            return Err(MinerError::InvalidTemplate(
                "candidate transaction ID does not match its contents".into(),
            ));
        }
        let actual_size = u64::try_from(offered.transaction.encoded_size()?)
            .map_err(|_| MinerError::InvalidTemplate("transaction size overflow".into()))?;
        if actual_size != offered.serialized_size {
            return Err(MinerError::InvalidTemplate(
                "candidate transaction size does not match its contents".into(),
            ));
        }
        let Some(next_fees) = total_fees.checked_add(offered.fee) else {
            continue;
        };
        let mut next_transactions = selected.clone();
        next_transactions.push(offered.transaction.clone());
        let next_candidate = make_candidate(template, payout, &next_transactions, next_fees)?;
        if next_candidate.encoded_size()? <= max_size {
            selected = next_transactions;
            total_fees = next_fees;
            candidate = next_candidate;
        }
    }
    Ok(candidate)
}

fn make_candidate(
    template: &BlockTemplate,
    payout: &dyn PayoutProvider,
    transactions: &[crate::transaction::Transaction],
    fees: u128,
) -> Result<Block, MinerError> {
    let total_reward = template
        .subsidy
        .checked_add(fees)
        .ok_or_else(|| MinerError::InvalidTemplate("subsidy plus fees overflow".into()))?;
    let outputs = payout.outputs_for_reward(total_reward)?;
    validate_payout_outputs(&outputs, total_reward)?;
    Ok(Block::new(
        template.previous_block,
        template.height,
        template.timestamp,
        template.target,
        0,
        CoinbaseTransaction {
            height: template.height,
            outputs,
        },
        transactions.to_vec(),
    )?)
}

fn validate_payout_outputs(outputs: &[TxOutput], expected: u128) -> Result<(), MinerError> {
    if outputs.is_empty() {
        return Err(MinerError::InvalidPayout(
            "payout provider returned no outputs".into(),
        ));
    }
    let mut total = 0u128;
    for output in outputs {
        if output.amount == 0 || !output.address.suite.is_standardized() {
            return Err(MinerError::InvalidPayout(
                "payout outputs must be positive and use standardized suites".into(),
            ));
        }
        total = total
            .checked_add(output.amount)
            .ok_or_else(|| MinerError::InvalidPayout("payout amount overflow".into()))?;
    }
    if total != expected {
        return Err(MinerError::InvalidPayout(format!(
            "outputs total {total}, expected {expected}"
        )));
    }
    Ok(())
}

/// Runs a solo miner against a node's block-template and block-submit protocol.
pub fn run_miner(
    node_address: SocketAddr,
    payout: &dyn PayoutProvider,
    threads: usize,
    mode: RandomXMode,
    poll_interval: Duration,
) -> Result<(), MinerError> {
    run_miner_with_shutdown(
        node_address,
        payout,
        threads,
        mode,
        poll_interval,
        Arc::new(AtomicBool::new(false)),
        |event| match event {
            MinerEvent::Started { height } => {
                eprintln!("Mining height {height} with {threads} workers ({mode:?} mode)")
            }
            MinerEvent::BlockAccepted { id, is_best_chain } => eprintln!(
                "Accepted block {} (best chain: {is_best_chain})",
                encode_hex(&id)
            ),
            MinerEvent::BlockRejected { reason } => {
                eprintln!("Node rejected mined block: {reason}")
            }
            MinerEvent::Stopped => {}
        },
    )
}

/// Runs a solo miner until `shutdown` is set or an unrecoverable error occurs.
///
/// The callback is invoked for mining lifecycle and block-submission updates.
/// Cancellation is checked between node requests and at least every 100 ms
/// while workers are searching.
pub fn run_miner_with_shutdown(
    node_address: SocketAddr,
    payout: &dyn PayoutProvider,
    threads: usize,
    mode: RandomXMode,
    poll_interval: Duration,
    shutdown: Arc<AtomicBool>,
    mut on_event: impl FnMut(MinerEvent),
) -> Result<(), MinerError> {
    if poll_interval.is_zero() {
        return Err(MinerError::InvalidConfiguration(
            "template polling interval must be positive".into(),
        ));
    }
    if shutdown.load(Ordering::Acquire) {
        on_event(MinerEvent::Stopped);
        return Ok(());
    }
    let client = P2pClient::new(node_address);
    let mut template = request_template(&client, None)?
        .ok_or_else(|| MinerError::InvalidTemplate("node returned no template".into()))?;
    if shutdown.load(Ordering::Acquire) {
        on_event(MinerEvent::Stopped);
        return Ok(());
    }
    let workers = MiningWorkers::new(threads, mode)?;

    loop {
        if shutdown.load(Ordering::Acquire) {
            on_event(MinerEvent::Stopped);
            return Ok(());
        }
        let candidate = build_candidate_block(&template, payout)?;
        workers.set_job(template.template_id, candidate.header.clone())?;
        on_event(MinerEvent::Started {
            height: template.height,
        });
        let mut last_template_check = Instant::now();
        loop {
            if shutdown.load(Ordering::Acquire) {
                on_event(MinerEvent::Stopped);
                return Ok(());
            }
            let check_interval = poll_interval.min(Duration::from_millis(100));
            match workers.events.recv_timeout(check_interval) {
                Ok(WorkerEvent::Found { template_id, nonce })
                    if template_id == template.template_id =>
                {
                    let mut block = candidate.clone();
                    block.header.nonce = nonce;
                    match client.send_block(block) {
                        Ok(Message::Accepted {
                            object,
                            id,
                            is_best_chain,
                            ..
                        }) if object == "block" => {
                            on_event(MinerEvent::BlockAccepted {
                                id,
                                is_best_chain: is_best_chain.unwrap_or(false),
                            });
                        }
                        Ok(Message::Rejected { reason }) => {
                            on_event(MinerEvent::BlockRejected { reason });
                        }
                        Ok(other) => {
                            return Err(MinerError::UnexpectedResponse(format!("{other:?}")));
                        }
                        Err(error) => {
                            on_event(MinerEvent::BlockRejected {
                                reason: format!("could not submit mined block: {error}"),
                            });
                        }
                    }
                    if shutdown.load(Ordering::Acquire) {
                        on_event(MinerEvent::Stopped);
                        return Ok(());
                    }
                    template = request_template(&client, None)?.ok_or_else(|| {
                        MinerError::InvalidTemplate("node returned no template".into())
                    })?;
                    break;
                }
                Ok(WorkerEvent::Found { .. }) => {}
                Ok(WorkerEvent::Failed(error)) => return Err(MinerError::Worker(error)),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(MinerError::Worker(
                        "all mining workers stopped unexpectedly".into(),
                    ));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if last_template_check.elapsed() >= poll_interval {
                        if let Some(updated) =
                            request_template(&client, Some(template.template_id))?
                        {
                            if updated.previous_block != template.previous_block
                                || updated.height != template.height
                                || updated.target != template.target
                                || updated.template_id != template.template_id
                            {
                                template = updated;
                                break;
                            }
                        }
                        last_template_check = Instant::now();
                    }
                }
            }
        }
    }
}

/// Events emitted by a running solo miner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MinerEvent {
    /// Mining workers started searching a block at this height.
    Started { height: u64 },
    /// The node accepted a submitted block.
    BlockAccepted { id: Hash, is_best_chain: bool },
    /// The node rejected a block or submission failed.
    BlockRejected { reason: String },
    /// Mining stopped after a shutdown request.
    Stopped,
}

fn request_template(
    client: &P2pClient,
    known_template_id: Option<Hash>,
) -> Result<Option<BlockTemplate>, MinerError> {
    match client.get_template(known_template_id)? {
        Message::TemplateData { template: None } => Ok(None),
        Message::TemplateData {
            template: Some(template),
        } => {
            if template.network_id != *NETWORK_ID {
                return Err(MinerError::NetworkMismatch {
                    expected: *NETWORK_ID,
                    actual: template.network_id,
                });
            }
            Ok(Some(template))
        }
        other => Err(MinerError::UnexpectedResponse(format!("{other:?}"))),
    }
}

struct MiningJob {
    template_id: Hash,
    header: crate::block::BlockHeader,
    solved: AtomicBool,
}

struct WorkerState {
    current: RwLock<Option<Arc<MiningJob>>>,
    generation: AtomicU64,
    shutdown: AtomicBool,
}

enum WorkerEvent {
    Found { template_id: Hash, nonce: u64 },
    Failed(String),
}

struct MiningWorkers {
    state: Arc<WorkerState>,
    handles: Vec<JoinHandle<()>>,
    events: Receiver<WorkerEvent>,
}

impl MiningWorkers {
    fn new(threads: usize, mode: RandomXMode) -> Result<Self, MinerError> {
        if threads == 0 || threads > MAX_MINER_THREADS {
            return Err(MinerError::InvalidConfiguration(format!(
                "worker count must be between 1 and {MAX_MINER_THREADS}"
            )));
        }
        if mode == RandomXMode::Full && threads != 1 {
            return Err(MinerError::InvalidConfiguration(
                "full-memory mode supports one worker; each worker needs its own dataset".into(),
            ));
        }
        let worker_step = u64::try_from(threads)
            .map_err(|_| MinerError::InvalidConfiguration("worker count overflow".into()))?;
        let state = Arc::new(WorkerState {
            current: RwLock::new(None),
            generation: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
        });
        let (sender, events) = mpsc::channel();
        let mut handles = Vec::with_capacity(threads);
        for worker_id in 0..threads {
            let state = Arc::clone(&state);
            let sender = sender.clone();
            let key = RANDOMX_KEY.to_vec();
            let handle = thread::Builder::new()
                .name(format!("pq-pow-miner-{worker_id}"))
                .spawn(move || {
                    worker_loop(worker_id as u64, worker_step, mode, &key, state, sender)
                })?;
            handles.push(handle);
        }
        drop(sender);
        Ok(Self {
            state,
            handles,
            events,
        })
    }

    fn set_job(
        &self,
        template_id: Hash,
        header: crate::block::BlockHeader,
    ) -> Result<(), MinerError> {
        let generation = self.state.generation.load(Ordering::Acquire);
        let next_generation = generation
            .checked_add(1)
            .ok_or_else(|| MinerError::Worker("job generation overflow".into()))?;
        let mut current = self
            .state
            .current
            .write()
            .map_err(|_| MinerError::Worker("mining job lock was poisoned".into()))?;
        *current = Some(Arc::new(MiningJob {
            template_id,
            header,
            solved: AtomicBool::new(false),
        }));
        self.state
            .generation
            .store(next_generation, Ordering::Release);
        Ok(())
    }
}

impl Drop for MiningWorkers {
    fn drop(&mut self) {
        self.state.shutdown.store(true, Ordering::Release);
        for handle in self.handles.drain(..) {
            if handle.join().is_err() {
                eprintln!("mining worker panicked");
            }
        }
    }
}

fn worker_loop(
    worker_id: u64,
    worker_step: u64,
    mode: RandomXMode,
    key: &[u8],
    state: Arc<WorkerState>,
    sender: Sender<WorkerEvent>,
) {
    let engine = match RandomXEngine::new_with_mode(key, mode) {
        Ok(engine) => engine,
        Err(error) => {
            let _ = sender.send(WorkerEvent::Failed(error.to_string()));
            return;
        }
    };
    let mut observed_generation = 0;
    let mut job: Option<Arc<MiningJob>> = None;
    let mut nonce = worker_id;
    loop {
        if state.shutdown.load(Ordering::Acquire) {
            return;
        }
        let generation = state.generation.load(Ordering::Acquire);
        if generation != observed_generation {
            let latest = match state.current.read() {
                Ok(current) => current.clone(),
                Err(_) => {
                    let _ = sender.send(WorkerEvent::Failed("mining job lock was poisoned".into()));
                    return;
                }
            };
            job = latest;
            observed_generation = generation;
            nonce = worker_id;
        }
        let Some(current_job) = job.as_ref() else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        if current_job.solved.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        let mut header = current_job.header.clone();
        header.nonce = nonce;
        let hash = match engine.hash(&header.encode()) {
            Ok(hash) => hash,
            Err(error) => {
                let _ = sender.send(WorkerEvent::Failed(error.to_string()));
                return;
            }
        };
        if hash_meets_target(&hash, &header.target)
            && !current_job.solved.swap(true, Ordering::AcqRel)
            && sender
                .send(WorkerEvent::Found {
                    template_id: current_job.template_id,
                    nonce,
                })
                .is_err()
        {
            return;
        }
        nonce = match nonce.checked_add(worker_step) {
            Some(next) => next,
            None => {
                let _ = sender.send(WorkerEvent::Failed("nonce space exhausted".into()));
                return;
            }
        };
    }
}

fn encode_hex(bytes: &Hash) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

/// Miner configuration and runtime errors.
#[derive(Debug, Error)]
pub enum MinerError {
    /// Block construction or RandomX operation failed.
    #[error(transparent)]
    Block(#[from] BlockError),
    /// Transaction encoding or ID calculation failed.
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    /// Template peer communication failed.
    #[error(transparent)]
    P2p(#[from] P2pError),
    /// Socket or worker-thread setup failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A template could not safely be used for mining.
    #[error("invalid block template: {0}")]
    InvalidTemplate(String),
    /// Payout outputs are malformed or inconsistent with the reward.
    #[error("invalid coinbase payout: {0}")]
    InvalidPayout(String),
    /// Local and remote network identifiers differ.
    #[error("template network ID {actual:02x?} does not match {expected:02x?}")]
    NetworkMismatch { expected: Hash, actual: Hash },
    /// Miner configuration is invalid.
    #[error("invalid miner configuration: {0}")]
    InvalidConfiguration(String),
    /// Mining worker failed.
    #[error("mining worker failed: {0}")]
    Worker(String),
    /// Node returned a message not expected by the miner.
    #[error("unexpected node response: {0}")]
    UnexpectedResponse(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block::{BLOCK_SUBSIDY, DEFAULT_TARGET},
        crypto::SignatureSuite,
    };

    #[test]
    fn miner_reports_stopped_without_connecting_when_already_cancelled() {
        let payout = WeightedPayoutProvider::new(vec![(
            Address {
                suite: SignatureSuite::MlDsa44,
                public_key_hash: [1; 32],
            },
            1,
        )])
        .unwrap();
        let shutdown = Arc::new(AtomicBool::new(true));
        let mut events = Vec::new();

        run_miner_with_shutdown(
            SocketAddr::from(([127, 0, 0, 1], 1)),
            &payout,
            1,
            RandomXMode::Light,
            Duration::from_secs(1),
            shutdown,
            |event| events.push(event),
        )
        .unwrap();

        assert_eq!(events, [MinerEvent::Stopped]);
    }

    #[test]
    fn weighted_coinbase_outputs_sum_exactly_to_the_reward() {
        let first = Address {
            suite: SignatureSuite::MlDsa44,
            public_key_hash: [1; 32],
        };
        let second = Address {
            suite: SignatureSuite::MlDsa65,
            public_key_hash: [2; 32],
        };
        let payout = WeightedPayoutProvider::new(vec![(first, 1), (second, 2)]).unwrap();
        let outputs = payout.outputs_for_reward(BLOCK_SUBSIDY + 2).unwrap();
        assert_eq!(outputs[0].amount + outputs[1].amount, BLOCK_SUBSIDY + 2);
        assert!(outputs.iter().all(|output| output.amount > 0));
    }

    #[test]
    fn empty_candidate_block_uses_the_exact_fixed_subsidy() {
        let address = Address {
            suite: SignatureSuite::MlDsa44,
            public_key_hash: [3; 32],
        };
        let payout = WeightedPayoutProvider::new(vec![(address, 1)]).unwrap();
        let template = BlockTemplate {
            network_id: *NETWORK_ID,
            template_id: [4; 32],
            height: 0,
            previous_block: [0; 32],
            timestamp: 1,
            target: DEFAULT_TARGET,
            candidates: vec![],
            max_block_size: MAX_BLOCK_SIZE as u64,
            subsidy: BLOCK_SUBSIDY,
        };
        let block = build_candidate_block(&template, &payout).unwrap();
        assert_eq!(block.coinbase.outputs[0].amount, BLOCK_SUBSIDY);
        assert!(block.transactions.is_empty());
    }
}
