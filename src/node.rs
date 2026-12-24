//! Persistent node state, mempool, and TCP peer serving/synchronization.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::mpsc::{SyncSender, TryRecvError, sync_channel},
    thread,
    time::{Duration, Instant},
};

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    block::{
        BLOCK_SUBSIDY, Block, BlockError, MAX_BLOCK_SIZE, NETWORK_ID, RANDOMX_KEY, RandomXEngine,
    },
    chain::{BlockAcceptance, Blockchain, ChainError, ConsensusParams, StoredTransaction},
    crypto::Hash,
    p2p::{
        AddressActivity, AddressSummary, AddressUtxo, BlockTemplate, MAX_ADDRESS_PAGE_SIZE,
        MAX_BLOCKS_PER_RESPONSE, MAX_PEERS_PER_RESPONSE, MempoolTransaction, Message,
        OnionPeerAddress, P2pClient, P2pError, TemplateTransaction, read_message, write_message,
    },
    storage::{BlockStore, StoreError},
    transaction::{OutPoint, Transaction, TxOutput},
    utxo::{UtxoStore, UtxoStoreError},
};

const PEER_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_SCAN_INTERVAL: Duration = Duration::from_secs(60);
const PEER_SCAN_FEW_PEERS_INTERVAL: Duration = Duration::from_secs(15);
const PEER_SCAN_NO_PEERS_INTERVAL: Duration = Duration::from_secs(5);
const FEW_RESPONSIVE_PEERS: usize = 3;
const MAX_KNOWN_PEERS: usize = 64;
/// Maximum number of transactions retained in the in-memory mempool.
pub const MAX_MEMPOOL_TRANSACTIONS: usize = 64;
const TEMPLATE_NON_TRANSACTION_RESERVE: usize = 64 * 1024;

#[derive(Clone, Debug)]
struct MempoolEntry {
    transaction: Transaction,
    fee: u128,
    serialized_size: usize,
}

/// A fee-rate-ordered set of transactions suitable for a block template.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MempoolSelection {
    /// Transactions ordered by descending fee per serialized byte.
    pub transactions: Vec<Transaction>,
    /// Sum of fees that the block's coinbase must claim for these transactions.
    pub total_fees: u128,
    /// Encoded ordinary-transaction section size, including per-item length prefixes.
    pub encoded_size: usize,
}

/// A persistent blockchain node with a mempool and configured peers.
pub struct Node {
    chain: Blockchain,
    randomx: RandomXEngine,
    store: BlockStore,
    utxo_store: UtxoStore,
    peer_cache_path: PathBuf,
    mempool: BTreeMap<Hash, MempoolEntry>,
    mempool_spent: HashSet<OutPoint>,
    peers: Vec<SocketAddr>,
    onion_peers: Vec<OnionPeerAddress>,
    advertised_onion_peer: Option<OnionPeerAddress>,
    socks5_proxy: Option<SocketAddr>,
    allow_clearnet_peer_connections: bool,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct PeerCache {
    #[serde(default)]
    peers: Vec<SocketAddr>,
    #[serde(default)]
    onion_peers: Vec<OnionPeerAddress>,
    #[serde(default)]
    advertised_onion_peer: Option<OnionPeerAddress>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum PeerSource {
    Socket(SocketAddr),
    Onion(OnionPeerAddress),
}

struct PeerScanTarget {
    source: PeerSource,
    client: P2pClient,
}

enum PeerScanEvent {
    Discovered {
        peer: String,
        response: Result<Message, String>,
    },
    SyncBlock {
        peer: String,
        block: Block,
        acknowledgement: SyncSender<Result<(), String>>,
    },
    Failed {
        peer: String,
        operation: &'static str,
        error: String,
    },
    Finished {
        responsive_peers: usize,
    },
}

#[derive(Default)]
struct AddressScan {
    utxos: Vec<AddressUtxo>,
    history: Vec<AddressActivity>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("chain_height", &self.chain.next_height())
            .field("tip", &self.chain.tip())
            .field("mempool_size", &self.mempool.len())
            .field("peer_count", &self.known_peer_count())
            .finish_non_exhaustive()
    }
}

impl Node {
    /// Opens a node's block archive and reconstructs all indexes/state by
    /// revalidating its saved blocks.
    pub fn open(
        directory: impl AsRef<Path>,
        params: ConsensusParams,
        randomx_key: &[u8],
    ) -> Result<Self, NodeError> {
        let directory = directory.as_ref();
        let store = BlockStore::open(directory)?;
        let peer_cache_path = directory.join("peers.json");
        let peer_cache = load_peer_cache(&peer_cache_path)?;
        if peer_cache.peers.len() + peer_cache.onion_peers.len() > MAX_KNOWN_PEERS {
            return Err(NodeError::PeerCacheLimit);
        }
        if peer_cache.onion_peers.iter().any(|peer| !peer.is_valid()) {
            return Err(P2pError::InvalidOnionAddress.into());
        }
        if peer_cache
            .advertised_onion_peer
            .as_ref()
            .is_some_and(|peer| !peer.is_valid())
        {
            return Err(P2pError::InvalidOnionAddress.into());
        }
        let randomx = RandomXEngine::new(randomx_key)?;
        let mut chain = Blockchain::new(params);
        store.visit_blocks(|block| chain.append(block, &randomx).map(|_| ()))??;
        let utxo_store = UtxoStore::open(directory)?;
        if !utxo_store.matches_chain_state(
            chain.tip(),
            chain.utxo_count(),
            |outpoint, output| chain.utxo(outpoint) == Some(output),
        )? {
            utxo_store.replace_all(chain.utxos(), chain.tip())?;
        }
        Ok(Self {
            chain,
            randomx,
            store,
            utxo_store,
            peer_cache_path,
            mempool: BTreeMap::new(),
            mempool_spent: HashSet::new(),
            peers: peer_cache.peers,
            onion_peers: peer_cache.onion_peers,
            advertised_onion_peer: peer_cache.advertised_onion_peer,
            socks5_proxy: None,
            allow_clearnet_peer_connections: false,
        })
    }

    /// Opens a node using this project's fixed prototype RandomX key.
    pub fn open_default(
        directory: impl AsRef<Path>,
        params: ConsensusParams,
    ) -> Result<Self, NodeError> {
        Self::open(directory, params, RANDOMX_KEY)
    }

    /// Returns read-only access to the validated chain.
    pub fn chain(&self) -> &Blockchain {
        &self.chain
    }

    /// Reads an output from the durable best-chain UTXO database.
    pub fn stored_utxo(&self, outpoint: &OutPoint) -> Result<Option<TxOutput>, NodeError> {
        Ok(self.utxo_store.get(outpoint)?)
    }

    /// Returns the number of unconfirmed transactions in the mempool.
    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    /// Selects transactions greedily by descending fee per serialized byte.
    ///
    /// `max_bytes` applies to the ordinary-transaction section only and
    /// includes each transaction's four-byte block length prefix. Callers must
    /// reserve space for the block header and coinbase separately.
    pub fn select_mempool_transactions(
        &self,
        max_bytes: usize,
    ) -> Result<MempoolSelection, NodeError> {
        let mut selection = MempoolSelection {
            transactions: Vec::new(),
            total_fees: 0,
            encoded_size: 0,
        };
        for candidate in self.mempool_candidates(max_bytes) {
            selection.total_fees = selection
                .total_fees
                .checked_add(candidate.fee)
                .ok_or(ChainError::AmountOverflow)?;
            selection.encoded_size = selection
                .encoded_size
                .checked_add(candidate.serialized_size as usize + 4)
                .ok_or(BlockError::EncodingSizeOverflow)?;
            selection.transactions.push(candidate.transaction);
        }
        Ok(selection)
    }

    /// Returns fee-ranked mempool candidates that fit the supplied byte budget.
    pub fn mempool_candidates(&self, max_bytes: usize) -> Vec<TemplateTransaction> {
        let mut entries: Vec<_> = self.mempool.iter().collect();
        entries.sort_by(|(left_id, left), (right_id, right)| {
            compare_fee_rate(
                right.fee,
                right.serialized_size,
                left.fee,
                left.serialized_size,
            )
            .then_with(|| left_id.cmp(right_id))
        });

        let mut candidates = Vec::new();
        let mut used_bytes = 0usize;
        for (txid, entry) in entries {
            let Some(entry_size) = entry.serialized_size.checked_add(4) else {
                continue;
            };
            if entry_size > max_bytes.saturating_sub(used_bytes) {
                continue;
            }
            used_bytes += entry_size;
            candidates.push(TemplateTransaction {
                txid: *txid,
                transaction: entry.transaction.clone(),
                fee: entry.fee,
                serialized_size: entry.serialized_size as u64,
            });
        }
        candidates
    }

    /// Builds the current template skeleton with fee-ranked candidate transactions.
    pub fn block_template(&self) -> Result<BlockTemplate, NodeError> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ChainError::SystemClock)?
            .as_secs()
            .max(
                self.chain
                    .blocks()
                    .last()
                    .map_or(0, |parent| parent.header.timestamp),
            );
        let candidates = self
            .mempool_candidates(MAX_BLOCK_SIZE.saturating_sub(TEMPLATE_NON_TRANSACTION_RESERVE));
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"pq-pow-blockchain/block-template/v1");
        hasher.update(&*NETWORK_ID);
        hasher.update(&self.chain.tip().unwrap_or([0; 32]));
        hasher.update(&self.chain.next_height().to_le_bytes());
        let target = self.chain.expected_target_for_next()?;
        hasher.update(&target);
        for candidate in &candidates {
            hasher.update(&candidate.txid);
            hasher.update(&candidate.fee.to_le_bytes());
            hasher.update(&candidate.serialized_size.to_le_bytes());
        }
        Ok(BlockTemplate {
            network_id: *NETWORK_ID,
            template_id: *hasher.finalize().as_bytes(),
            height: self.chain.next_height(),
            previous_block: self.chain.tip().unwrap_or([0; 32]),
            timestamp,
            target,
            candidates,
            max_block_size: MAX_BLOCK_SIZE as u64,
            subsidy: BLOCK_SUBSIDY,
        })
    }

    /// Returns canonical-chain balance and activity counts for an address.
    pub fn address_summary(
        &self,
        address: crate::crypto::Address,
    ) -> Result<AddressSummary, NodeError> {
        let scan = self.scan_address(address)?;
        let mut confirmed_balance = 0u128;
        let mut available_balance = 0u128;
        let mut available_utxo_count = 0u64;
        for utxo in &scan.utxos {
            confirmed_balance = confirmed_balance
                .checked_add(utxo.output.amount)
                .ok_or(ChainError::AmountOverflow)?;
            if !utxo.reserved_by_mempool {
                available_balance = available_balance
                    .checked_add(utxo.output.amount)
                    .ok_or(ChainError::AmountOverflow)?;
                available_utxo_count = available_utxo_count
                    .checked_add(1)
                    .ok_or(ChainError::AmountOverflow)?;
            }
        }
        Ok(AddressSummary {
            address,
            confirmed_balance,
            available_balance,
            utxo_count: u64::try_from(scan.utxos.len()).map_err(|_| ChainError::AmountOverflow)?,
            available_utxo_count,
            history_count: u64::try_from(scan.history.len())
                .map_err(|_| ChainError::AmountOverflow)?,
        })
    }

    /// Returns a page of unspent outputs for an address.
    pub fn address_utxos(
        &self,
        address: crate::crypto::Address,
        offset: u64,
        limit: u16,
    ) -> Result<(u64, Vec<AddressUtxo>), NodeError> {
        validate_address_page(limit)?;
        let scan = self.scan_address(address)?;
        Ok(page(&scan.utxos, offset, limit))
    }

    /// Returns a newest-first page of canonical-chain activity for an address.
    pub fn address_history(
        &self,
        address: crate::crypto::Address,
        offset: u64,
        limit: u16,
    ) -> Result<(u64, Vec<AddressActivity>), NodeError> {
        validate_address_page(limit)?;
        let scan = self.scan_address(address)?;
        Ok(page(&scan.history, offset, limit))
    }

    /// Returns the current mempool in descending fee-rate order.
    pub fn mempool_transactions(&self) -> Vec<MempoolTransaction> {
        self.mempool_candidates(usize::MAX)
            .into_iter()
            .map(|entry| MempoolTransaction {
                txid: entry.txid,
                fee: entry.fee,
                serialized_size: entry.serialized_size,
            })
            .collect()
    }

    fn scan_address(&self, address: crate::crypto::Address) -> Result<AddressScan, NodeError> {
        let mut tracked = HashMap::<OutPoint, AddressUtxo>::new();
        let mut history = Vec::new();

        for (height, block) in self.chain.blocks().iter().enumerate() {
            let height = u64::try_from(height).map_err(|_| ChainError::HeightOverflow)?;
            let coinbase_id = block.coinbase.txid()?;
            let coinbase_received = sum_address_outputs(&block.coinbase.outputs, address)?;
            if coinbase_received > 0 {
                history.push(AddressActivity {
                    txid: coinbase_id,
                    height,
                    coinbase: true,
                    received: coinbase_received,
                    spent: 0,
                });
            }

            for transaction in &block.transactions {
                let txid = transaction.txid().map_err(ChainError::from)?;
                let mut spent = 0u128;
                for input in &transaction.inputs {
                    if let Some(utxo) = tracked.remove(&input.previous_output) {
                        spent = spent
                            .checked_add(utxo.output.amount)
                            .ok_or(ChainError::AmountOverflow)?;
                    }
                }

                let mut received = 0u128;
                for (index, output) in transaction.outputs.iter().enumerate() {
                    if output.address == address {
                        received = received
                            .checked_add(output.amount)
                            .ok_or(ChainError::AmountOverflow)?;
                        let output_index =
                            u32::try_from(index).map_err(|_| ChainError::AmountOverflow)?;
                        let outpoint = OutPoint {
                            transaction_id: txid,
                            output_index,
                        };
                        tracked.insert(
                            outpoint,
                            AddressUtxo {
                                outpoint,
                                output: *output,
                                created_height: height,
                                coinbase: false,
                                reserved_by_mempool: false,
                            },
                        );
                    }
                }
                if received > 0 || spent > 0 {
                    history.push(AddressActivity {
                        txid,
                        height,
                        coinbase: false,
                        received,
                        spent,
                    });
                }
            }

            for (index, output) in block.coinbase.outputs.iter().enumerate() {
                if output.address == address {
                    let output_index =
                        u32::try_from(index).map_err(|_| ChainError::AmountOverflow)?;
                    let outpoint = OutPoint {
                        transaction_id: coinbase_id,
                        output_index,
                    };
                    tracked.insert(
                        outpoint,
                        AddressUtxo {
                            outpoint,
                            output: *output,
                            created_height: height,
                            coinbase: true,
                            reserved_by_mempool: false,
                        },
                    );
                }
            }
        }

        let mut utxos: Vec<_> = tracked.into_values().collect();
        for utxo in &mut utxos {
            utxo.reserved_by_mempool = self.mempool_spent.contains(&utxo.outpoint);
        }
        utxos.sort_by(|left, right| {
            left.outpoint
                .transaction_id
                .cmp(&right.outpoint.transaction_id)
                .then_with(|| left.outpoint.output_index.cmp(&right.outpoint.output_index))
        });
        history.reverse();
        Ok(AddressScan { utxos, history })
    }

    /// Adds a peer address for best-effort block/transaction relaying.
    pub fn add_peer(&mut self, address: SocketAddr) -> Result<(), NodeError> {
        if self.peers.contains(&address) {
            return Ok(());
        }
        if self.known_peer_count() >= MAX_KNOWN_PEERS {
            return Err(NodeError::PeerLimitReached);
        }
        self.peers.push(address);
        if let Err(error) = self.persist_peer_cache() {
            self.peers.pop();
            return Err(error);
        }
        Ok(())
    }

    fn persist_peer_cache(&self) -> Result<(), NodeError> {
        let temporary_path = self.peer_cache_path.with_extension("tmp");
        fs::write(
            &temporary_path,
            serde_json::to_vec(&PeerCache {
                peers: self.peers.clone(),
                onion_peers: self.onion_peers.clone(),
                advertised_onion_peer: self.advertised_onion_peer.clone(),
            })?,
        )?;
        fs::rename(temporary_path, &self.peer_cache_path)?;
        Ok(())
    }

    /// Adds a validated onion endpoint for peer exchange and optional relaying.
    pub fn add_onion_peer(&mut self, peer: OnionPeerAddress) -> Result<(), NodeError> {
        if !peer.is_valid() {
            return Err(P2pError::InvalidOnionAddress.into());
        }
        if self.onion_peers.contains(&peer) {
            return Ok(());
        }
        if self.known_peer_count() >= MAX_KNOWN_PEERS {
            return Err(NodeError::PeerLimitReached);
        }
        self.onion_peers.push(peer);
        if let Err(error) = self.persist_peer_cache() {
            self.onion_peers.pop();
            return Err(error);
        }
        Ok(())
    }

    /// Sets the local SOCKS5 proxy used for outbound peer connections.
    pub fn set_socks5_proxy(&mut self, proxy: SocketAddr) {
        self.socks5_proxy = Some(proxy);
    }

    /// Allows outbound IP peer connections to bypass SOCKS5.
    ///
    /// Onion peers continue to use SOCKS5. This is intended only for an
    /// explicit clearnet opt-in.
    pub fn set_allow_clearnet_peer_connections(&mut self, allow: bool) {
        self.allow_clearnet_peer_connections = allow;
    }

    /// Publishes this node's Tor v3 address in peer-exchange responses.
    pub fn set_advertised_onion_peer(&mut self, peer: OnionPeerAddress) -> Result<(), NodeError> {
        if !peer.is_valid() {
            return Err(P2pError::InvalidOnionAddress.into());
        }
        let previous = self.advertised_onion_peer.replace(peer);
        if let Err(error) = self.persist_peer_cache() {
            self.advertised_onion_peer = previous;
            return Err(error);
        }
        Ok(())
    }

    fn known_peer_count(&self) -> usize {
        self.peers.len() + self.onion_peers.len()
    }

    fn client_for_socket(&self, address: SocketAddr) -> P2pClient {
        match self.socks5_proxy {
            Some(proxy) if !self.allow_clearnet_peer_connections => {
                P2pClient::socket_through_socks5(proxy, address)
            }
            _ => P2pClient::new(address),
        }
    }

    /// Adds a publicly routable peer learned through an untrusted discovery
    /// source. Non-public addresses are rejected before they can be contacted.
    pub fn add_discovered_peer(&mut self, address: SocketAddr) -> Result<bool, NodeError> {
        if !Self::is_public_peer_address(address) || self.peers.contains(&address) {
            return Ok(false);
        }
        self.add_peer(address)?;
        Ok(true)
    }

    /// Returns whether an address is safe to try as a publicly discovered peer.
    pub fn is_public_peer_address(address: SocketAddr) -> bool {
        is_public_peer(address)
    }

    /// Returns configured and discovered peer addresses.
    pub fn peer_addresses(&self) -> &[SocketAddr] {
        &self.peers
    }

    /// Returns configured and discovered Tor v3 peer endpoints.
    pub fn onion_peer_addresses(&self) -> &[OnionPeerAddress] {
        &self.onion_peers
    }

    /// Returns this node's configured onion address, if it is advertised.
    pub fn advertised_onion_peer(&self) -> Option<&OnionPeerAddress> {
        self.advertised_onion_peer.as_ref()
    }

    /// Queries one peer for candidate addresses and adds routable, unique peers.
    pub fn discover_from(&mut self, address: SocketAddr) -> Result<usize, NodeError> {
        self.discover_with_client(self.client_for_socket(address), PeerSource::Socket(address))
    }

    /// Queries an onion peer for candidate addresses through the configured
    /// SOCKS5 proxy.
    pub fn discover_onion_from(&mut self, address: OnionPeerAddress) -> Result<usize, NodeError> {
        let proxy = self.socks5_proxy.ok_or(NodeError::Socks5ProxyRequired)?;
        self.discover_with_client(
            P2pClient::through_socks5(proxy, address.clone()),
            PeerSource::Onion(address),
        )
    }

    fn discover_with_client(
        &mut self,
        client: P2pClient,
        source: PeerSource,
    ) -> Result<usize, NodeError> {
        self.remember_peer(source)?;
        let response = client.request(&Message::GetPeers)?;
        let Message::Peers {
            network_id,
            peers,
            onion_peers,
        } = response
        else {
            return Err(NodeError::UnexpectedPeerResponse(
                "peer returned a non-peer-list response".into(),
            ));
        };
        self.add_peer_candidates(network_id, peers, onion_peers)
    }

    fn add_peer_candidates(
        &mut self,
        network_id: Hash,
        peers: Vec<SocketAddr>,
        onion_peers: Vec<OnionPeerAddress>,
    ) -> Result<usize, NodeError> {
        if network_id != *NETWORK_ID {
            return Err(NodeError::NetworkMismatch {
                expected: *NETWORK_ID,
                actual: network_id,
            });
        }
        if peers.len() + onion_peers.len() > MAX_PEERS_PER_RESPONSE {
            return Err(NodeError::UnexpectedPeerResponse(
                "peer exceeded the address-list limit".into(),
            ));
        }
        let original_count = self.known_peer_count();
        let original_socket_count = self.peers.len();
        let original_onion_count = self.onion_peers.len();
        for peer in peers {
            if is_public_peer(peer) && !self.peers.contains(&peer) {
                if self.known_peer_count() >= MAX_KNOWN_PEERS {
                    break;
                }
                self.peers.push(peer);
            }
        }
        for peer in onion_peers {
            if peer.is_valid() && !self.onion_peers.contains(&peer) {
                if self.known_peer_count() >= MAX_KNOWN_PEERS {
                    break;
                }
                self.onion_peers.push(peer);
            }
        }
        if self.known_peer_count() != original_count {
            if let Err(error) = self.persist_peer_cache() {
                self.peers.truncate(original_socket_count);
                self.onion_peers.truncate(original_onion_count);
                return Err(error);
            }
        }
        Ok(self.known_peer_count() - original_count)
    }

    /// Fully validates and persists a block, then updates canonical state if
    /// this block's branch has strictly more cumulative work.
    pub fn submit_block(&mut self, block: Block) -> Result<BlockAcceptance, NodeError> {
        self.accept_block(block)
            .map(|(acceptance, _new)| acceptance)
    }

    /// Validates and places a transaction into the in-memory mempool.
    pub fn submit_transaction(&mut self, transaction: Transaction) -> Result<Hash, NodeError> {
        let could_replace = transaction
            .inputs
            .iter()
            .any(|input| self.mempool_spent.contains(&input.previous_output));
        if self.mempool.len() >= MAX_MEMPOOL_TRANSACTIONS && !could_replace {
            return Err(NodeError::MempoolFull);
        }
        let (txid, fee, serialized_size) =
            self.chain.validate_transaction_with_fee(&transaction)?;
        if self.chain.is_transaction_on_best_chain(&txid) || self.mempool.contains_key(&txid) {
            return Err(NodeError::AlreadyKnownTransaction);
        }

        let transaction_inputs: HashSet<_> = transaction
            .inputs
            .iter()
            .map(|input| input.previous_output)
            .collect();
        let conflicts: Vec<_> = self
            .mempool
            .iter()
            .filter(|(_, entry)| {
                entry
                    .transaction
                    .inputs
                    .iter()
                    .any(|input| transaction_inputs.contains(&input.previous_output))
            })
            .map(|(conflict_id, _)| *conflict_id)
            .collect();

        let mut replaced_fees = 0u128;
        for conflict_id in &conflicts {
            let conflict = self
                .mempool
                .get(conflict_id)
                .ok_or(NodeError::MempoolConflict)?;
            if compare_fee_rate(fee, serialized_size, conflict.fee, conflict.serialized_size)
                != Ordering::Greater
            {
                return Err(NodeError::ReplacementFeeTooLow);
            }
            replaced_fees = replaced_fees
                .checked_add(conflict.fee)
                .ok_or(ChainError::AmountOverflow)?;
        }
        if !conflicts.is_empty() && fee <= replaced_fees {
            return Err(NodeError::ReplacementFeeTooLow);
        }
        if self.mempool.len() - conflicts.len() >= MAX_MEMPOOL_TRANSACTIONS {
            return Err(NodeError::MempoolFull);
        }

        for conflict_id in conflicts {
            if let Some(conflict) = self.mempool.remove(&conflict_id) {
                for input in &conflict.transaction.inputs {
                    self.mempool_spent.remove(&input.previous_output);
                }
            }
        }
        for input in &transaction.inputs {
            self.mempool_spent.insert(input.previous_output);
        }
        self.mempool.insert(
            txid,
            MempoolEntry {
                transaction,
                fee,
                serialized_size,
            },
        );
        Ok(txid)
    }

    /// Looks up a block by ID, including valid side branches.
    pub fn get_block(&self, block_id: &Hash) -> Option<&Block> {
        self.chain.get_block(block_id)
    }

    /// Looks up a confirmed or mempool transaction by ID.
    pub fn get_transaction(&self, txid: &Hash) -> Option<StoredTransaction> {
        self.mempool
            .get(txid)
            .map(|entry| StoredTransaction::Ordinary(entry.transaction.clone()))
            .or_else(|| self.chain.get_transaction(txid).cloned())
    }

    /// Synchronizes from a peer when that peer has more cumulative work.
    ///
    /// Blocks are requested in bounded batches from genesis. Known blocks are
    /// skipped, allowing the chain validator to accept divergent side branches
    /// and perform a reorganization when their cumulative work wins.
    pub fn sync_from(&mut self, address: SocketAddr) -> Result<usize, NodeError> {
        self.add_peer(address)?;
        self.sync_with_client(self.client_for_socket(address))
    }

    /// Synchronizes from an onion peer through the configured SOCKS5 proxy.
    pub fn sync_onion_from(&mut self, address: OnionPeerAddress) -> Result<usize, NodeError> {
        let proxy = self.socks5_proxy.ok_or(NodeError::Socks5ProxyRequired)?;
        self.add_onion_peer(address.clone())?;
        self.sync_with_client(P2pClient::through_socks5(proxy, address))
    }

    fn sync_with_client(&mut self, client: P2pClient) -> Result<usize, NodeError> {
        let response = client.get_tip()?;
        let (remote_height, cumulative_work) = match response {
            Message::Tip {
                network_id,
                height: Some(height),
                block_id: Some(_),
                cumulative_work,
            } if network_id == *NETWORK_ID => (height, cumulative_work),
            Message::Tip {
                network_id,
                height: None,
                block_id: None,
                ..
            } if network_id == *NETWORK_ID => return Ok(0),
            Message::Tip { network_id, .. } if network_id != *NETWORK_ID => {
                return Err(NodeError::NetworkMismatch {
                    expected: *NETWORK_ID,
                    actual: network_id,
                });
            }
            Message::Tip { .. } => {
                return Err(NodeError::UnexpectedPeerResponse(
                    "peer returned malformed chain-tip data".into(),
                ));
            }
            _ => {
                return Err(NodeError::UnexpectedPeerResponse(
                    "peer returned malformed chain-tip data".into(),
                ));
            }
        };
        let remote_work = BigUint::parse_bytes(cumulative_work.as_bytes(), 16)
            .ok_or_else(|| NodeError::UnexpectedPeerResponse("invalid chainwork".into()))?;
        let local_work = self.chain.cumulative_work();
        if remote_work <= local_work {
            return Ok(0);
        }

        let mut start_height = 0u64;
        let mut accepted_count = 0usize;
        while start_height <= remote_height {
            let response = client.request(&Message::GetBlocks {
                start_height,
                count: MAX_BLOCKS_PER_RESPONSE as u8,
            })?;
            let Message::Blocks {
                start_height: response_height,
                blocks,
            } = response
            else {
                return Err(NodeError::UnexpectedPeerResponse(
                    "peer returned a non-blocks response".into(),
                ));
            };
            if response_height != start_height || blocks.is_empty() {
                return Err(NodeError::UnexpectedPeerResponse(
                    "peer returned an incomplete block range".into(),
                ));
            }
            if blocks.len() > MAX_BLOCKS_PER_RESPONSE {
                return Err(NodeError::UnexpectedPeerResponse(
                    "peer exceeded the block range limit".into(),
                ));
            }
            let batch_len = blocks.len();
            for block in blocks {
                let id = block.block_id(&self.randomx)?;
                if self.chain.get_block(&id).is_none() {
                    self.submit_block(block)?;
                    accepted_count += 1;
                }
            }
            start_height = start_height
                .checked_add(u64::try_from(batch_len).map_err(|_| {
                    NodeError::UnexpectedPeerResponse("block count overflow".into())
                })?)
                .ok_or(NodeError::UnexpectedPeerResponse(
                    "block height overflow".into(),
                ))?;
            if start_height <= remote_height && batch_len < MAX_BLOCKS_PER_RESPONSE {
                return Err(NodeError::UnexpectedPeerResponse(
                    "peer returned an incomplete block range".into(),
                ));
            }
        }
        Ok(accepted_count)
    }

    /// Accepts inbound TCP connections while periodically rediscovering and
    /// syncing from every known peer. Requests are handled sequentially from a
    /// bounded queue; malformed/disconnected peers do not stop the listener.
    pub fn serve(&mut self, address: SocketAddr) -> Result<(), NodeError> {
        let listener = TcpListener::bind(address)?;
        let (incoming_tx, incoming_rx) = sync_channel(64);
        thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if incoming_tx.send(Ok(stream)).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        let _ = incoming_tx.send(Err(error));
                        break;
                    }
                }
            }
        });
        let (peer_event_tx, peer_event_rx) = sync_channel(64);
        let mut scan_running = false;
        let mut next_scan = Instant::now();

        loop {
            match incoming_rx.try_recv() {
                Ok(Ok(mut stream)) => {
                    if let Err(error) = self.handle_stream(&mut stream) {
                        eprintln!("peer connection failed: {error}");
                    }
                }
                Ok(Err(error)) => return Err(NodeError::Io(error)),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    return Err(NodeError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "peer listener stopped",
                    )));
                }
            }

            match peer_event_rx.try_recv() {
                Ok(PeerScanEvent::Discovered { peer, response }) => match response {
                    Ok(Message::Peers {
                        network_id,
                        peers,
                        onion_peers,
                    }) => {
                        if let Err(error) = self.add_peer_candidates(network_id, peers, onion_peers)
                        {
                            eprintln!("Peer discovery failed via {peer}: {error}");
                        }
                    }
                    Ok(response) => {
                        eprintln!(
                            "Peer discovery failed via {peer}: unexpected response {response:?}"
                        );
                    }
                    Err(error) => eprintln!("Peer discovery failed via {peer}: {error}"),
                },
                Ok(PeerScanEvent::SyncBlock {
                    peer,
                    block,
                    acknowledgement,
                }) => {
                    let result = self
                        .submit_block(block)
                        .map(|acceptance| {
                            println!(
                                "Accepted block {} at height {} from {peer}",
                                encode_hex(&acceptance.block_id),
                                acceptance.height
                            );
                        })
                        .map_err(|error| error.to_string());
                    if let Err(error) = &result {
                        eprintln!("Synchronization failed from {peer}: {error}");
                    }
                    let _ = acknowledgement.send(result);
                }
                Ok(PeerScanEvent::Failed {
                    peer,
                    operation,
                    error,
                }) => eprintln!("{operation} failed for {peer}: {error}"),
                Ok(PeerScanEvent::Finished { responsive_peers }) => {
                    scan_running = false;
                    next_scan = Instant::now() + peer_scan_retry_interval(responsive_peers);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) if scan_running => {
                    return Err(NodeError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "peer scanner stopped",
                    )));
                }
                Err(TryRecvError::Disconnected) => {}
            }

            if !scan_running && Instant::now() >= next_scan {
                scan_running = true;
                let targets = self.peer_scan_targets();
                let local_work = self.chain.cumulative_work().clone();
                let advertised_onion_peer = self.advertised_onion_peer.clone();
                let events = peer_event_tx.clone();
                thread::spawn(move || {
                    Self::run_peer_scan(targets, local_work, advertised_onion_peer, events);
                });
            }

            thread::sleep(Duration::from_millis(10));
        }
    }

    fn peer_scan_targets(&self) -> Vec<PeerScanTarget> {
        let mut targets: Vec<_> = self
            .peers
            .iter()
            .copied()
            .map(|address| PeerScanTarget {
                source: PeerSource::Socket(address),
                client: self.client_for_socket(address),
            })
            .collect();
        if let Some(proxy) = self.socks5_proxy {
            targets.extend(
                self.onion_peers
                    .iter()
                    .filter(|peer| self.advertised_onion_peer.as_ref() != Some(*peer))
                    .cloned()
                    .map(|peer| PeerScanTarget {
                        source: PeerSource::Onion(peer.clone()),
                        client: P2pClient::through_socks5(proxy, peer),
                    }),
            );
        }
        targets
    }

    fn run_peer_scan(
        targets: Vec<PeerScanTarget>,
        local_work: BigUint,
        advertised_onion_peer: Option<OnionPeerAddress>,
        events: SyncSender<PeerScanEvent>,
    ) {
        let mut responsive_peers = 0;
        for target in targets {
            let peer = match &target.source {
                PeerSource::Socket(address) => address.to_string(),
                PeerSource::Onion(address) => address.to_string(),
            };
            let peer_list = match target.client.request(&Message::GetPeers) {
                Ok(response) => {
                    responsive_peers += 1;
                    response
                }
                Err(error) => {
                    if events
                        .send(PeerScanEvent::Discovered {
                            peer,
                            response: Err(error.to_string()),
                        })
                        .is_err()
                    {
                        return;
                    }
                    continue;
                }
            };
            if events
                .send(PeerScanEvent::Discovered {
                    peer: peer.clone(),
                    response: Ok(peer_list),
                })
                .is_err()
            {
                return;
            }

            if let Some(advertised_onion_peer) = &advertised_onion_peer {
                let announcement = target.client.request(&Message::AnnounceOnionPeer {
                    network_id: *NETWORK_ID,
                    peer: advertised_onion_peer.clone(),
                });
                let failure = match announcement {
                    Ok(Message::OnionPeerAnnouncement {
                        network_id,
                        accepted: true,
                    }) if network_id == *NETWORK_ID => None,
                    Ok(Message::OnionPeerAnnouncement {
                        network_id,
                        accepted: false,
                    }) if network_id == *NETWORK_ID => Some("peer cache is full".to_owned()),
                    Ok(Message::Rejected { reason }) => Some(reason),
                    Ok(response) => Some(format!("unexpected response {response:?}")),
                    Err(error) => Some(error.to_string()),
                };
                if let Some(error) = failure
                    && events
                        .send(PeerScanEvent::Failed {
                            peer: peer.clone(),
                            operation: "Onion peer announcement",
                            error,
                        })
                        .is_err()
                {
                    return;
                }
            }

            let response = match target.client.get_tip() {
                Ok(response) => response,
                Err(error) => {
                    if events
                        .send(PeerScanEvent::Failed {
                            peer,
                            operation: "Synchronization",
                            error: error.to_string(),
                        })
                        .is_err()
                    {
                        return;
                    }
                    continue;
                }
            };
            let (remote_height, cumulative_work) = match response {
                Message::Tip {
                    network_id,
                    height: Some(height),
                    block_id: Some(_),
                    cumulative_work,
                } if network_id == *NETWORK_ID => (height, cumulative_work),
                Message::Tip {
                    network_id,
                    height: None,
                    block_id: None,
                    ..
                } if network_id == *NETWORK_ID => continue,
                Message::Tip { network_id, .. } if network_id != *NETWORK_ID => {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer,
                        operation: "Synchronization",
                        error: format!("peer has a different network ID {network_id:02x?}"),
                    });
                    continue;
                }
                _ => {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer,
                        operation: "Synchronization",
                        error: "peer returned malformed chain-tip data".into(),
                    });
                    continue;
                }
            };
            let Some(remote_work) = BigUint::parse_bytes(cumulative_work.as_bytes(), 16) else {
                let _ = events.send(PeerScanEvent::Failed {
                    peer,
                    operation: "Synchronization",
                    error: "peer returned invalid chainwork".into(),
                });
                continue;
            };
            if remote_work <= local_work {
                continue;
            }

            let mut start_height = 0u64;
            'sync: while start_height <= remote_height {
                let response = match target.client.request(&Message::GetBlocks {
                    start_height,
                    count: MAX_BLOCKS_PER_RESPONSE as u8,
                }) {
                    Ok(response) => response,
                    Err(error) => {
                        let _ = events.send(PeerScanEvent::Failed {
                            peer: peer.clone(),
                            operation: "Synchronization",
                            error: error.to_string(),
                        });
                        break;
                    }
                };
                let Message::Blocks {
                    start_height: response_height,
                    blocks,
                } = response
                else {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer: peer.clone(),
                        operation: "Synchronization",
                        error: "peer returned a non-blocks response".into(),
                    });
                    break;
                };
                if response_height != start_height
                    || blocks.is_empty()
                    || blocks.len() > MAX_BLOCKS_PER_RESPONSE
                {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer: peer.clone(),
                        operation: "Synchronization",
                        error: "peer returned an invalid block range".into(),
                    });
                    break;
                }

                let batch_len = blocks.len();
                for block in blocks {
                    let (ack_tx, ack_rx) = sync_channel(0);
                    if events
                        .send(PeerScanEvent::SyncBlock {
                            peer: peer.clone(),
                            block,
                            acknowledgement: ack_tx,
                        })
                        .is_err()
                    {
                        return;
                    }
                    match ack_rx.recv() {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) | Err(_) => break 'sync,
                    }
                }
                let Ok(advance) = u64::try_from(batch_len) else {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer: peer.clone(),
                        operation: "Synchronization",
                        error: "block count overflow".into(),
                    });
                    break;
                };
                let Some(next_height) = start_height.checked_add(advance) else {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer: peer.clone(),
                        operation: "Synchronization",
                        error: "block height overflow".into(),
                    });
                    break;
                };
                if next_height <= start_height {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer: peer.clone(),
                        operation: "Synchronization",
                        error: "peer returned an empty block range".into(),
                    });
                    break;
                }
                start_height = next_height;
                if start_height <= remote_height && batch_len < MAX_BLOCKS_PER_RESPONSE {
                    let _ = events.send(PeerScanEvent::Failed {
                        peer: peer.clone(),
                        operation: "Synchronization",
                        error: "peer returned an incomplete block range".into(),
                    });
                    break;
                }
            }
        }
        let _ = events.send(PeerScanEvent::Finished { responsive_peers });
    }

    fn remember_peer(&mut self, source: PeerSource) -> Result<(), NodeError> {
        match source {
            PeerSource::Socket(address) => self.add_peer(address),
            PeerSource::Onion(address) => self.add_onion_peer(address),
        }
    }

    /// Handles one protocol message directly, useful for embedding a node.
    pub fn handle_message(&mut self, request: Message) -> Result<Message, NodeError> {
        match request {
            Message::GetTip => Ok(self.tip_message()),
            Message::GetPeers => {
                let advertised_onion_count = usize::from(
                    self.advertised_onion_peer
                        .as_ref()
                        .is_some_and(OnionPeerAddress::is_valid),
                );
                let peers: Vec<_> = self
                    .peers
                    .iter()
                    .copied()
                    .filter(|peer| is_public_peer(*peer))
                    .take(MAX_PEERS_PER_RESPONSE - advertised_onion_count)
                    .collect();
                let remaining = MAX_PEERS_PER_RESPONSE - peers.len();
                let mut onion_peers = Vec::with_capacity(remaining);
                if remaining > 0
                    && let Some(advertised) = &self.advertised_onion_peer
                    && advertised.is_valid()
                {
                    onion_peers.push(advertised.clone());
                }
                for peer in &self.onion_peers {
                    if onion_peers.len() == remaining {
                        break;
                    }
                    if peer.is_valid() && !onion_peers.contains(peer) {
                        onion_peers.push(peer.clone());
                    }
                }
                Ok(Message::Peers {
                    network_id: *NETWORK_ID,
                    peers,
                    onion_peers,
                })
            }
            Message::AnnounceOnionPeer { network_id, peer } => {
                if network_id != *NETWORK_ID {
                    return Ok(Message::Rejected {
                        reason: "peer announcement has a different network ID".into(),
                    });
                }
                if !peer.is_valid() {
                    return Ok(Message::Rejected {
                        reason: "invalid Tor v3 onion peer address".into(),
                    });
                }
                match self.add_onion_peer(peer) {
                    Ok(()) => Ok(Message::OnionPeerAnnouncement {
                        network_id: *NETWORK_ID,
                        accepted: true,
                    }),
                    Err(NodeError::PeerLimitReached) => Ok(Message::OnionPeerAnnouncement {
                        network_id: *NETWORK_ID,
                        accepted: false,
                    }),
                    Err(error) => Err(error),
                }
            }
            Message::GetAddressSummary { address } => Ok(Message::AddressSummaryData {
                summary: self.address_summary(address)?,
            }),
            Message::GetAddressUtxos {
                address,
                offset,
                limit,
            } => {
                if !valid_address_page_limit(limit) {
                    return Ok(invalid_address_page_response());
                }
                let (total, utxos) = self.address_utxos(address, offset, limit)?;
                Ok(Message::AddressUtxosData {
                    address,
                    offset,
                    total,
                    utxos,
                })
            }
            Message::GetAddressHistory {
                address,
                offset,
                limit,
            } => {
                if !valid_address_page_limit(limit) {
                    return Ok(invalid_address_page_response());
                }
                let (total, entries) = self.address_history(address, offset, limit)?;
                Ok(Message::AddressHistoryData {
                    address,
                    offset,
                    total,
                    entries,
                })
            }
            Message::GetMempool => Ok(Message::MempoolData {
                transactions: self.mempool_transactions(),
            }),
            Message::GetTemplate { known_template_id } => {
                let template = self.block_template()?;
                let unchanged = known_template_id == Some(template.template_id);
                Ok(Message::TemplateData {
                    template: (!unchanged).then_some(template),
                })
            }
            Message::GetBlock { block_id } => Ok(Message::BlockData {
                block: self.chain.get_block(&block_id).cloned(),
            }),
            Message::GetTransaction { txid } => Ok(Message::TransactionData {
                transaction: self.get_transaction(&txid),
                confirmations: self.chain.transaction_confirmations(&txid),
                fee: self
                    .mempool
                    .get(&txid)
                    .map(|entry| entry.fee)
                    .or_else(|| self.chain.transaction_fee(&txid)),
            }),
            Message::GetBlocks {
                start_height,
                count,
            } => {
                if count == 0 || count as usize > MAX_BLOCKS_PER_RESPONSE {
                    return Ok(Message::Rejected {
                        reason: format!(
                            "block range count must be between 1 and {MAX_BLOCKS_PER_RESPONSE}"
                        ),
                    });
                }
                let start = usize::try_from(start_height).map_err(|_| {
                    NodeError::UnexpectedPeerResponse("height does not fit memory index".into())
                })?;
                let blocks = self
                    .chain
                    .blocks()
                    .get(start..)
                    .unwrap_or_default()
                    .iter()
                    .take(count as usize)
                    .cloned()
                    .collect();
                Ok(Message::Blocks {
                    start_height,
                    blocks,
                })
            }
            Message::SubmitBlock { block } => {
                let (acceptance, new_block) = match self.accept_block(block.clone()) {
                    Ok(result) => result,
                    Err(error) => {
                        return Ok(Message::Rejected {
                            reason: error.to_string(),
                        });
                    }
                };
                let relay_failures = if new_block {
                    self.relay(&Message::SubmitBlock { block })
                } else {
                    Vec::new()
                };
                Ok(accepted_block_message(acceptance, relay_failures))
            }
            Message::SubmitTransaction { transaction } => {
                let txid = match self.submit_transaction(transaction.clone()) {
                    Ok(txid) => txid,
                    Err(error) => {
                        return Ok(Message::Rejected {
                            reason: error.to_string(),
                        });
                    }
                };
                let relay_failures = self.relay(&Message::SubmitTransaction { transaction });
                Ok(Message::Accepted {
                    object: "transaction".into(),
                    id: txid,
                    height: None,
                    is_best_chain: None,
                    cumulative_work: None,
                    relay_failures,
                })
            }
            _ => Ok(Message::Rejected {
                reason: "message type is not valid as a request".into(),
            }),
        }
    }

    fn handle_stream(&mut self, stream: &mut TcpStream) -> Result<(), NodeError> {
        stream.set_read_timeout(Some(PEER_TIMEOUT))?;
        stream.set_write_timeout(Some(PEER_TIMEOUT))?;
        let request = read_message(stream)?;
        match request {
            Message::SubmitBlock { block } => {
                let (response, should_relay) = match self.accept_block(block.clone()) {
                    Ok((acceptance, new_block)) => {
                        (accepted_block_message(acceptance, Vec::new()), new_block)
                    }
                    Err(error) => (
                        Message::Rejected {
                            reason: error.to_string(),
                        },
                        false,
                    ),
                };
                write_message(stream, &response)?;
                if should_relay {
                    self.relay_async(Message::SubmitBlock { block });
                }
            }
            Message::SubmitTransaction { transaction } => {
                let response = match self.submit_transaction(transaction.clone()) {
                    Ok(txid) => Message::Accepted {
                        object: "transaction".into(),
                        id: txid,
                        height: None,
                        is_best_chain: None,
                        cumulative_work: None,
                        relay_failures: Vec::new(),
                    },
                    Err(error) => Message::Rejected {
                        reason: error.to_string(),
                    },
                };
                let should_relay = matches!(&response, Message::Accepted { .. });
                write_message(stream, &response)?;
                if should_relay {
                    self.relay_async(Message::SubmitTransaction { transaction });
                }
            }
            request => {
                let response = self.handle_message(request)?;
                write_message(stream, &response)?;
            }
        }
        Ok(())
    }

    fn accept_block(&mut self, block: Block) -> Result<(BlockAcceptance, bool), NodeError> {
        let block_id = block.block_id(&self.randomx)?;
        if let Some(known) = self.chain.block_acceptance(&block_id) {
            if self.chain.get_block(&block_id) == Some(&block) {
                return Ok((known, false));
            }
            return Err(NodeError::BlockBodyMismatch);
        }
        let store = &self.store;
        let utxo_store = &self.utxo_store;
        let acceptance = self.chain.append_with_hook(
            block,
            &self.randomx,
            |id, block, operations, tip| {
                store.save(id, block)?;
                utxo_store.apply(operations, tip)?;
                Ok::<(), NodeError>(())
            },
        )??;
        if acceptance.is_best_chain {
            self.revalidate_mempool();
        }
        Ok((acceptance, true))
    }

    fn revalidate_mempool(&mut self) {
        let old_mempool = std::mem::take(&mut self.mempool);
        self.mempool_spent.clear();
        let mut old_entries: Vec<_> = old_mempool.into_iter().collect();
        old_entries.sort_by(|(left_id, left), (right_id, right)| {
            compare_fee_rate(
                right.fee,
                right.serialized_size,
                left.fee,
                left.serialized_size,
            )
            .then_with(|| left_id.cmp(right_id))
        });
        for (txid, mut entry) in old_entries {
            let Ok((validated_id, fee, serialized_size)) =
                self.chain.validate_transaction_with_fee(&entry.transaction)
            else {
                continue;
            };
            if self.chain.is_transaction_on_best_chain(&txid)
                || validated_id != txid
                || entry
                    .transaction
                    .inputs
                    .iter()
                    .any(|input| self.mempool_spent.contains(&input.previous_output))
            {
                continue;
            }
            if self.mempool.len() >= MAX_MEMPOOL_TRANSACTIONS {
                break;
            }
            for input in &entry.transaction.inputs {
                self.mempool_spent.insert(input.previous_output);
            }
            entry.fee = fee;
            entry.serialized_size = serialized_size;
            self.mempool.insert(txid, entry);
        }
    }

    fn tip_message(&self) -> Message {
        let height = self.chain.next_height().checked_sub(1);
        Message::Tip {
            network_id: *NETWORK_ID,
            height,
            block_id: self.chain.tip(),
            cumulative_work: self.chain.cumulative_work().to_str_radix(16),
        }
    }

    /// Announces this node's configured onion endpoint to its known peers.
    /// Failed sends are returned for logging and do not interrupt startup.
    pub fn announce_onion_peer_to_known_peers(&self) -> Vec<String> {
        let Some(peer) = self.advertised_onion_peer.clone() else {
            return Vec::new();
        };
        let message = Message::AnnounceOnionPeer {
            network_id: *NETWORK_ID,
            peer,
        };
        let mut failures = Vec::new();
        for address in &self.peers {
            self.collect_onion_announcement_failure(
                self.client_for_socket(*address),
                &message,
                &address.to_string(),
                &mut failures,
            );
        }
        if let Some(proxy) = self.socks5_proxy {
            for address in &self.onion_peers {
                self.collect_onion_announcement_failure(
                    P2pClient::through_socks5(proxy, address.clone()),
                    &message,
                    &address.to_string(),
                    &mut failures,
                );
            }
        }
        failures
    }

    fn collect_onion_announcement_failure(
        &self,
        client: P2pClient,
        message: &Message,
        address: &str,
        failures: &mut Vec<String>,
    ) {
        match client.request(message) {
            Ok(Message::OnionPeerAnnouncement {
                network_id,
                accepted: true,
            }) if network_id == *NETWORK_ID => {}
            Ok(Message::OnionPeerAnnouncement {
                network_id,
                accepted: false,
            }) if network_id == *NETWORK_ID => {
                failures.push(format!("{address}: peer cache is full"));
            }
            Ok(Message::Rejected { reason }) => failures.push(format!("{address}: {reason}")),
            Ok(response) => failures.push(format!("{address}: unexpected response {response:?}")),
            Err(error) => failures.push(format!("{address}: {error}")),
        }
    }

    fn relay(&self, message: &Message) -> Vec<String> {
        Self::relay_to_targets(self.relay_targets(), message)
    }

    fn relay_async(&self, message: Message) {
        let targets = self.relay_targets();
        thread::spawn(move || {
            for failure in Self::relay_to_targets(targets, &message) {
                eprintln!("Peer relay failed: {failure}");
            }
        });
    }

    fn relay_targets(&self) -> Vec<(String, P2pClient)> {
        let mut targets: Vec<_> = self
            .peers
            .iter()
            .copied()
            .map(|peer| (peer.to_string(), self.client_for_socket(peer)))
            .collect();
        if let Some(proxy) = self.socks5_proxy {
            targets.extend(
                self.onion_peers
                    .iter()
                    .cloned()
                    .map(|peer| (peer.to_string(), P2pClient::through_socks5(proxy, peer))),
            );
        }
        targets
    }

    fn relay_to_targets(targets: Vec<(String, P2pClient)>, message: &Message) -> Vec<String> {
        let mut failures = Vec::new();
        for (peer, client) in targets {
            match client.request(message) {
                Ok(Message::Accepted { .. }) => {}
                Ok(Message::Rejected { reason }) => {
                    failures.push(format!("{peer}: {reason}"));
                }
                Ok(other) => failures.push(format!("{peer}: unexpected response {other:?}")),
                Err(error) => failures.push(format!("{peer}: {error}")),
            }
        }
        failures
    }
}

fn compare_fee_rate(
    left_fee: u128,
    left_size: usize,
    right_fee: u128,
    right_size: usize,
) -> Ordering {
    let left_size = left_size as u128;
    let right_size = right_size as u128;
    let whole_units = (left_fee / left_size).cmp(&(right_fee / right_size));
    if whole_units != Ordering::Equal {
        return whole_units;
    }
    ((left_fee % left_size) * right_size).cmp(&((right_fee % right_size) * left_size))
}

fn sum_address_outputs(
    outputs: &[TxOutput],
    address: crate::crypto::Address,
) -> Result<u128, NodeError> {
    outputs
        .iter()
        .filter(|output| output.address == address)
        .try_fold(0u128, |sum, output| {
            sum.checked_add(output.amount)
                .ok_or_else(|| ChainError::AmountOverflow.into())
        })
}

fn page<T: Clone>(items: &[T], offset: u64, limit: u16) -> (u64, Vec<T>) {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(items.len());
    let end = start.saturating_add(usize::from(limit)).min(items.len());
    (items.len() as u64, items[start..end].to_vec())
}

fn valid_address_page_limit(limit: u16) -> bool {
    (1..=MAX_ADDRESS_PAGE_SIZE).contains(&limit)
}

fn validate_address_page(limit: u16) -> Result<(), NodeError> {
    if valid_address_page_limit(limit) {
        Ok(())
    } else {
        Err(NodeError::InvalidAddressPage(limit))
    }
}

fn invalid_address_page_response() -> Message {
    Message::Rejected {
        reason: format!("address page limit must be between 1 and {MAX_ADDRESS_PAGE_SIZE}"),
    }
}

fn peer_scan_retry_interval(responsive_peers: usize) -> Duration {
    match responsive_peers {
        0 => PEER_SCAN_NO_PEERS_INTERVAL,
        1..=FEW_RESPONSIVE_PEERS => PEER_SCAN_FEW_PEERS_INTERVAL,
        _ => PEER_SCAN_INTERVAL,
    }
}

fn is_public_peer(peer: SocketAddr) -> bool {
    match peer.ip() {
        IpAddr::V4(address) => {
            !address.is_private()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_broadcast()
                && !address.is_unspecified()
                && !address.is_multicast()
        }
        IpAddr::V6(address) => {
            !address.is_loopback()
                && !address.is_unspecified()
                && !address.is_multicast()
                && !address.is_unique_local()
                && !address.is_unicast_link_local()
        }
    }
}

fn load_peer_cache(path: &Path) -> Result<PeerCache, NodeError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PeerCache::default());
        }
        Err(error) => return Err(NodeError::Io(error)),
    };
    Ok(serde_json::from_slice(&bytes)?)
}

fn accepted_block_message(accepted: BlockAcceptance, relay_failures: Vec<String>) -> Message {
    Message::Accepted {
        object: "block".into(),
        id: accepted.block_id,
        height: Some(accepted.height),
        is_best_chain: Some(accepted.is_best_chain),
        cumulative_work: Some(accepted.cumulative_work.to_str_radix(16)),
        relay_failures,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Persistent node and peer-operation errors.
#[derive(Debug, Error)]
pub enum NodeError {
    /// RandomX hashing or block identifier calculation failed.
    #[error(transparent)]
    Block(#[from] BlockError),
    /// Consensus validation failed.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// Block archive access failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Persistent UTXO database access failed.
    #[error(transparent)]
    UtxoStore(#[from] UtxoStoreError),
    /// Persistent peer-cache encoding or decoding failed.
    #[error("peer cache JSON failed: {0}")]
    PeerCacheJson(#[from] serde_json::Error),
    /// Peer protocol communication failed.
    #[error(transparent)]
    P2p(#[from] P2pError),
    /// TCP listener or stream operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A valid transaction already exists in the mempool or canonical chain.
    #[error("transaction is already known")]
    AlreadyKnownTransaction,
    /// A mempool transaction already spends one of this transaction's inputs.
    #[error("transaction conflicts with a pending mempool transaction")]
    MempoolConflict,
    /// A peer response was malformed or inconsistent.
    #[error("unexpected peer response: {0}")]
    UnexpectedPeerResponse(String),
    /// A known header ID was paired with block contents that do not match.
    #[error("known block identifier was submitted with different block contents")]
    BlockBodyMismatch,
    /// A peer belongs to a different consensus network.
    #[error("peer network ID {actual:02x?} does not match local network ID {expected:02x?}")]
    NetworkMismatch { expected: Hash, actual: Hash },
    /// The node already tracks the maximum configured/discovered peer set.
    #[error("maximum known peer count reached")]
    PeerLimitReached,
    /// An onion peer cannot be contacted without a configured SOCKS5 proxy.
    #[error("an onion peer requires a configured SOCKS5 proxy")]
    Socks5ProxyRequired,
    /// The persisted peer cache exceeds the supported peer limit.
    #[error("persisted peer cache exceeds the maximum known peer count")]
    PeerCacheLimit,
    /// An address query requested an unsupported page size.
    #[error("address page limit {0} is outside 1..={MAX_ADDRESS_PAGE_SIZE}")]
    InvalidAddressPage(u16),
    /// The in-memory transaction pool reached its configured capacity.
    #[error("mempool is full")]
    MempoolFull,
    /// A replacement must pay a higher fee rate and total fee.
    #[error("replacement transaction fee rate and total fee must both increase")]
    ReplacementFeeTooLow,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block::{BLOCK_SUBSIDY, CoinbaseTransaction},
        crypto::{KeyPair, SignatureSuite},
        p2p::Message,
        transaction::{OutPoint, Transaction, TxOutput},
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn socks_proxy_is_used_for_private_ip_peers_when_clearnet_is_not_allowed() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-socks-peer-{}-{nonce}",
            std::process::id()
        ));
        let mut node = Node::open(&directory, ConsensusParams::default(), RANDOMX_KEY).unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        node.set_socks5_proxy(proxy_address);

        let proxy_task = thread::spawn(move || {
            let (mut stream, _) = proxy.accept().unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 1]);
            assert_eq!(&request[4..8], &[127, 0, 0, 1]);
            stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });

        assert!(node.discover_from(proxy_address).is_err());
        assert_eq!(node.peer_addresses(), &[proxy_address]);
        proxy_task.join().unwrap();
        drop(node);
        let reloaded = Node::open(&directory, ConsensusParams::default(), RANDOMX_KEY).unwrap();
        assert_eq!(reloaded.peer_addresses(), &[proxy_address]);
        drop(reloaded);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn mined_block_response_does_not_wait_for_peer_relay() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-relay-timeout-{}-{nonce}",
            std::process::id()
        ));
        let params = ConsensusParams {
            target: [0xff; 32],
            ..ConsensusParams::default()
        };
        let mut node = Node::open(&directory, params, RANDOMX_KEY).unwrap();
        let miner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut block = Block::new(
            [0; 32],
            0,
            now,
            [0xff; 32],
            0,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        block.mine(&node.randomx, 1).unwrap();
        let block_id = block.block_id(&node.randomx).unwrap();

        let relay_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        node.add_peer(relay_listener.local_addr().unwrap()).unwrap();
        let relay_thread = thread::spawn(move || {
            let (mut stream, _) = relay_listener.accept().unwrap();
            assert!(matches!(
                read_message(&mut stream).unwrap(),
                Message::SubmitBlock { .. }
            ));
            thread::sleep(Duration::from_millis(500));
            write_message(
                &mut stream,
                &Message::Accepted {
                    object: "block".into(),
                    id: block_id,
                    height: Some(0),
                    is_best_chain: Some(true),
                    cumulative_work: Some("1".into()),
                    relay_failures: vec![],
                },
            )
            .unwrap();
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client_thread = thread::spawn(move || P2pClient::new(address).send_block(block));
        let (mut stream, _) = listener.accept().unwrap();
        let started = Instant::now();
        node.handle_stream(&mut stream).unwrap();
        let response_time = started.elapsed();
        assert!(matches!(
            client_thread.join().unwrap().unwrap(),
            Message::Accepted {
                object, id, ..
            } if object == "block" && id == block_id
        ));
        assert!(
            response_time < Duration::from_millis(400),
            "block submission waited for the delayed peer relay: {response_time:?}"
        );
        relay_thread.join().unwrap();
        drop(node);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn peer_scan_skips_other_requests_after_a_truncated_discovery_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(matches!(
                read_message(&mut stream).unwrap(),
                Message::GetPeers
            ));
        });
        let (events_tx, events_rx) = sync_channel(4);
        Node::run_peer_scan(
            vec![PeerScanTarget {
                source: PeerSource::Socket(address),
                client: P2pClient::new(address),
            }],
            BigUint::default(),
            None,
            events_tx,
        );
        assert!(matches!(
            events_rx.recv().unwrap(),
            PeerScanEvent::Discovered {
                response: Err(_),
                ..
            }
        ));
        assert!(matches!(
            events_rx.recv().unwrap(),
            PeerScanEvent::Finished {
                responsive_peers: 0
            }
        ));
        peer_thread.join().unwrap();
    }

    #[test]
    fn peer_retry_interval_is_shorter_when_few_peers_respond() {
        assert_eq!(peer_scan_retry_interval(0), PEER_SCAN_NO_PEERS_INTERVAL);
        assert_eq!(
            peer_scan_retry_interval(FEW_RESPONSIVE_PEERS),
            PEER_SCAN_FEW_PEERS_INTERVAL
        );
        assert_eq!(
            peer_scan_retry_interval(FEW_RESPONSIVE_PEERS + 1),
            PEER_SCAN_INTERVAL
        );
    }

    #[test]
    fn node_serves_peer_queries_and_reloads_persisted_history() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-node-{}-{nonce}",
            std::process::id()
        ));
        let params = ConsensusParams {
            target: [0xff; 32],
            difficulty_window_blocks: 1,
            ..ConsensusParams::default()
        };
        let mut node = Node::open(&directory, params, RANDOMX_KEY).unwrap();
        let miner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut block = Block::new(
            [0; 32],
            0,
            now,
            [0xff; 32],
            0,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        block.mine(&node.randomx, 1).unwrap();
        let accepted = node.submit_block(block.clone()).unwrap();
        let block_id = accepted.block_id;
        let coinbase_id = block.coinbase.txid().unwrap();
        let miner_address = miner.address();
        let receiver = KeyPair::generate(SignatureSuite::MlDsa65).unwrap();
        let receiver_address = receiver.address();
        let transaction = Transaction::sign(
            &[OutPoint {
                transaction_id: coinbase_id,
                output_index: 0,
            }],
            vec![TxOutput {
                address: receiver.address(),
                amount: BLOCK_SUBSIDY,
            }],
            &[&miner],
        )
        .unwrap();
        let txid = transaction.txid().unwrap();
        let relay_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_address = relay_listener.local_addr().unwrap();
        node.add_peer(relay_address).unwrap();
        let onion_peer = OnionPeerAddress::new("a".repeat(56), 18_444).unwrap();
        node.add_onion_peer(onion_peer.clone()).unwrap();
        let advertised_onion = OnionPeerAddress::new("b".repeat(56), 18_444).unwrap();
        node.set_advertised_onion_peer(advertised_onion.clone())
            .unwrap();
        let announced_onion = OnionPeerAddress::new("c".repeat(56), 18_444).unwrap();
        assert!(matches!(
        node.handle_message(Message::AnnounceOnionPeer {
            network_id: *NETWORK_ID,
            peer: announced_onion.clone(),
        })
        .unwrap(),
        Message::OnionPeerAnnouncement {
            network_id,
            accepted: true,
        } if network_id == *NETWORK_ID
        ));
        let mut wrong_network_id = *NETWORK_ID;
        wrong_network_id[0] ^= 1;
        assert!(matches!(
            node.handle_message(Message::AnnounceOnionPeer {
                network_id: wrong_network_id,
                peer: OnionPeerAddress::new("d".repeat(56), 18_444).unwrap(),
            })
            .unwrap(),
            Message::Rejected { .. }
        ));
        assert!(matches!(
            node.handle_message(Message::AnnounceOnionPeer {
                network_id: *NETWORK_ID,
                peer: OnionPeerAddress {
                    hostname: "invalid".into(),
                    port: 18_444,
                },
            })
            .unwrap(),
            Message::Rejected { .. }
        ));
        let relay_thread = thread::spawn(move || {
            let (mut stream, _) = relay_listener.accept().unwrap();
            let request = read_message(&mut stream).unwrap();
            let Message::SubmitTransaction { transaction } = request else {
                panic!("expected zero-fee transaction relay");
            };
            assert_eq!(transaction.txid().unwrap(), txid);
            thread::sleep(Duration::from_millis(500));
            write_message(
                &mut stream,
                &Message::Accepted {
                    object: "transaction".into(),
                    id: txid,
                    height: None,
                    is_best_chain: None,
                    cumulative_work: None,
                    relay_failures: vec![],
                },
            )
            .unwrap();
        });

        assert!(matches!(
            node.handle_message(Message::GetBlocks {
                start_height: 0,
                count: 1
            })
            .unwrap(),
            Message::Blocks { blocks, .. } if blocks == vec![block.clone()]
        ));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let request_thread = thread::spawn(move || {
            let client = P2pClient::new(address);
            let started = Instant::now();
            let transaction_response = client.send_transaction(transaction).unwrap();
            let relay_response_time = started.elapsed();
            (
                client.get_tip().unwrap(),
                client.request(&Message::GetPeers).unwrap(),
                client.get_block(block_id).unwrap(),
                transaction_response,
                relay_response_time,
                client.get_transaction(txid).unwrap(),
                client.get_template(None).unwrap(),
                client.get_address_summary(miner_address).unwrap(),
                client
                    .get_address_utxos(miner_address, 0, MAX_ADDRESS_PAGE_SIZE)
                    .unwrap(),
                client
                    .get_address_history(miner_address, 0, MAX_ADDRESS_PAGE_SIZE)
                    .unwrap(),
                client.get_mempool().unwrap(),
            )
        });
        for _ in 0..10 {
            let (mut stream, _) = listener.accept().unwrap();
            node.handle_stream(&mut stream).unwrap();
        }
        let (
            tip,
            peers,
            block_response,
            accepted_transaction,
            relay_response_time,
            transaction_response,
            template_response,
            address_summary,
            address_utxos,
            address_history,
            mempool,
        ) = request_thread.join().unwrap();
        assert!(matches!(
            tip,
            Message::Tip {
                height: Some(0),
                block_id: Some(id),
                ..
            } if id == accepted.block_id
        ));
        assert!(matches!(
            peers,
            Message::Peers {
                network_id,
                peers,
                onion_peers,
            }
                if network_id == *NETWORK_ID
                    && peers.is_empty()
                    && onion_peers
                        == vec![
                            advertised_onion.clone(),
                            onion_peer.clone(),
                            announced_onion.clone()
                        ]
        ));
        assert!(matches!(
            block_response,
            Message::BlockData { block: Some(found) } if found == block
        ));
        assert!(matches!(
            accepted_transaction,
            Message::Accepted {
                object, id, relay_failures, ..
            } if object == "transaction" && id == txid && relay_failures.is_empty()
        ));
        assert!(matches!(
            transaction_response,
            Message::TransactionData {
                transaction: Some(StoredTransaction::Ordinary(_)),
                confirmations: None,
                fee: Some(0),
            }
        ));
        assert!(
            relay_response_time < Duration::from_millis(400),
            "submission waited for the delayed peer relay: {relay_response_time:?}"
        );
        assert!(matches!(
            node.handle_message(Message::GetTransaction { txid: coinbase_id })
                .unwrap(),
            Message::TransactionData {
                transaction: Some(StoredTransaction::Coinbase(_)),
                confirmations: Some(1),
                fee: None,
            }
        ));
        let Message::TemplateData {
            template: Some(template),
        } = template_response
        else {
            panic!("expected full block template");
        };
        assert_eq!(template.network_id, *NETWORK_ID);
        assert_eq!(template.candidates.len(), 1);
        assert_eq!(template.candidates[0].txid, txid);
        assert_eq!(template.candidates[0].fee, 0);
        let payout = crate::miner::WeightedPayoutProvider::new(vec![(miner_address, 1)]).unwrap();
        let mut zero_fee_block = crate::miner::build_candidate_block(&template, &payout).unwrap();
        assert_eq!(zero_fee_block.transactions.len(), 1);
        assert_eq!(zero_fee_block.coinbase.outputs[0].amount, BLOCK_SUBSIDY);
        assert!(matches!(
            node.handle_message(Message::GetTemplate {
                known_template_id: Some(template.template_id),
            })
            .unwrap(),
            Message::TemplateData { template: None }
        ));
        assert_eq!(node.mempool_len(), 1);
        assert!(matches!(
            address_summary,
            Message::AddressSummaryData { summary }
                if summary.address == miner_address
                    && summary.confirmed_balance == BLOCK_SUBSIDY
                    && summary.available_balance == 0
                    && summary.utxo_count == 1
                    && summary.available_utxo_count == 0
                    && summary.history_count == 1
        ));
        assert!(matches!(
            address_utxos,
            Message::AddressUtxosData { utxos, total: 1, .. }
                if utxos[0].reserved_by_mempool && utxos[0].coinbase
        ));
        assert!(matches!(
            address_history,
            Message::AddressHistoryData { total: 1, entries, .. }
                if entries[0].txid == coinbase_id
                    && entries[0].received == BLOCK_SUBSIDY
                    && entries[0].spent == 0
        ));
        assert!(matches!(
            mempool,
            Message::MempoolData { transactions }
                if transactions.len() == 1 && transactions[0].fee == 0
        ));
        assert!(matches!(
            node.handle_message(Message::GetAddressUtxos {
                address: receiver_address,
                offset: 0,
                limit: MAX_ADDRESS_PAGE_SIZE + 1,
            })
            .unwrap(),
            Message::Rejected { .. }
        ));
        relay_thread.join().unwrap();

        zero_fee_block.mine(&node.randomx, 1).unwrap();
        let confirmed_block_id = zero_fee_block.block_id(&node.randomx).unwrap();
        node.submit_block(zero_fee_block).unwrap();
        assert!(matches!(
            node.handle_message(Message::GetTransaction { txid })
                .unwrap(),
            Message::TransactionData {
                transaction: Some(StoredTransaction::Ordinary(_)),
                confirmations: Some(1),
                fee: Some(0),
            }
        ));

        drop(node);
        let reloaded = Node::open(&directory, params, RANDOMX_KEY).unwrap();
        assert_eq!(reloaded.chain().tip(), Some(confirmed_block_id));
        assert_eq!(reloaded.get_block(&accepted.block_id), Some(&block));
        assert_eq!(reloaded.peer_addresses(), &[relay_address]);
        assert_eq!(
            reloaded.onion_peer_addresses(),
            &[onion_peer, announced_onion]
        );
        assert_eq!(reloaded.advertised_onion_peer(), Some(&advertised_onion));
        assert!(matches!(
            reloaded.chain().get_transaction(&coinbase_id),
            Some(StoredTransaction::Coinbase(_))
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_utxos_follow_spends_and_best_chain_reorganizations() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-utxo-reorg-{}-{nonce}",
            std::process::id()
        ));
        let params = ConsensusParams {
            target: [0xff; 32],
            ..ConsensusParams::default()
        };
        let mut node = Node::open(&directory, params, RANDOMX_KEY).unwrap();
        let miner = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let main_recipient = KeyPair::generate(SignatureSuite::MlDsa65).unwrap();
        let side_recipient = KeyPair::generate(SignatureSuite::MlDsa87).unwrap();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut genesis = Block::new(
            [0; 32],
            0,
            timestamp.saturating_sub(20),
            params.target,
            0,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: BLOCK_SUBSIDY,
                }],
            },
            vec![],
        )
        .unwrap();
        genesis.mine(&node.randomx, 1).unwrap();
        let genesis_id = node.submit_block(genesis.clone()).unwrap().block_id;
        let genesis_outpoint = OutPoint {
            transaction_id: genesis.coinbase.txid().unwrap(),
            output_index: 0,
        };
        assert_eq!(
            node.stored_utxo(&genesis_outpoint).unwrap(),
            Some(genesis.coinbase.outputs[0])
        );

        let main_transaction = Transaction::sign(
            &[genesis_outpoint],
            vec![TxOutput {
                address: main_recipient.address(),
                amount: BLOCK_SUBSIDY - 1,
            }],
            &[&miner],
        )
        .unwrap();
        let main_txid = main_transaction.txid().unwrap();
        let mut main_block = Block::new(
            genesis_id,
            1,
            timestamp,
            params.target,
            0,
            CoinbaseTransaction {
                height: 1,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: BLOCK_SUBSIDY + 1,
                }],
            },
            vec![main_transaction],
        )
        .unwrap();
        main_block.mine(&node.randomx, 1).unwrap();
        let main_id = node.submit_block(main_block.clone()).unwrap().block_id;
        let main_tx_outpoint = OutPoint {
            transaction_id: main_txid,
            output_index: 0,
        };
        let main_coinbase_outpoint = OutPoint {
            transaction_id: main_block.coinbase.txid().unwrap(),
            output_index: 0,
        };
        assert_eq!(node.stored_utxo(&genesis_outpoint).unwrap(), None);
        assert_eq!(
            node.stored_utxo(&main_tx_outpoint).unwrap(),
            Some(main_block.transactions[0].outputs[0])
        );
        assert!(matches!(
            node.handle_message(Message::GetTransaction { txid: main_txid })
                .unwrap(),
            Message::TransactionData {
                fee: Some(1),
                confirmations: Some(1),
                ..
            }
        ));

        let side_transaction = Transaction::sign(
            &[genesis_outpoint],
            vec![TxOutput {
                address: side_recipient.address(),
                amount: BLOCK_SUBSIDY - 2,
            }],
            &[&miner],
        )
        .unwrap();
        let side_txid = side_transaction.txid().unwrap();
        let mut side_block = Block::new(
            genesis_id,
            1,
            timestamp,
            params.target,
            1,
            CoinbaseTransaction {
                height: 1,
                outputs: vec![TxOutput {
                    address: miner.address(),
                    amount: BLOCK_SUBSIDY + 2,
                }],
            },
            vec![side_transaction],
        )
        .unwrap();
        side_block.mine(&node.randomx, 1).unwrap();
        let side_id = node.submit_block(side_block.clone()).unwrap().block_id;
        assert_eq!(node.chain().tip(), Some(main_id));
        assert!(node.stored_utxo(&main_tx_outpoint).unwrap().is_some());
        let side_tx_outpoint = OutPoint {
            transaction_id: side_txid,
            output_index: 0,
        };
        assert_eq!(node.stored_utxo(&side_tx_outpoint).unwrap(), None);
        assert!(node.stored_utxo(&main_coinbase_outpoint).unwrap().is_some());

        let mut side_child = Block::new(
            side_id,
            2,
            timestamp,
            node.chain().expected_target_for_next().unwrap(),
            2,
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
        let side_child_coinbase = OutPoint {
            transaction_id: side_child.coinbase.txid().unwrap(),
            output_index: 0,
        };
        side_child.mine(&node.randomx, 1).unwrap();
        node.submit_block(side_child).unwrap();
        assert_ne!(node.chain().tip(), Some(main_id));
        assert_eq!(node.stored_utxo(&main_tx_outpoint).unwrap(), None);
        assert_eq!(node.stored_utxo(&main_coinbase_outpoint).unwrap(), None);
        assert_eq!(
            node.stored_utxo(&side_tx_outpoint).unwrap(),
            Some(side_block.transactions[0].outputs[0])
        );
        assert!(matches!(
            node.handle_message(Message::GetTransaction { txid: side_txid })
                .unwrap(),
            Message::TransactionData {
                fee: Some(2),
                confirmations: Some(2),
                ..
            }
        ));
        assert!(node.stored_utxo(&side_child_coinbase).unwrap().is_some());

        drop(node);
        let reloaded = Node::open(&directory, params, RANDOMX_KEY).unwrap();
        assert_eq!(
            reloaded.stored_utxo(&side_tx_outpoint).unwrap(),
            Some(side_block.transactions[0].outputs[0])
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn mempool_rejects_new_transactions_at_its_capacity() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-mempool-{}-{nonce}",
            std::process::id()
        ));
        let mut node = Node::open_default(&directory, ConsensusParams::default()).unwrap();
        for index in 0..MAX_MEMPOOL_TRANSACTIONS {
            let id = [u8::try_from(index).unwrap(); 32];
            node.mempool.insert(
                id,
                MempoolEntry {
                    transaction: Transaction {
                        inputs: vec![],
                        outputs: vec![],
                    },
                    fee: 0,
                    serialized_size: 1,
                },
            );
        }
        assert!(matches!(
            node.submit_transaction(Transaction {
                inputs: vec![],
                outputs: vec![],
            }),
            Err(NodeError::MempoolFull)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn mempool_selects_by_fee_rate_and_replaces_conflicts_atomically() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-rbf-{}-{nonce}",
            std::process::id()
        ));
        let params = ConsensusParams {
            target: [0xff; 32],
            ..ConsensusParams::default()
        };
        let mut node = Node::open(&directory, params, RANDOMX_KEY).unwrap();
        let small_key = KeyPair::generate(SignatureSuite::MlDsa44).unwrap();
        let large_key = KeyPair::generate(SignatureSuite::MlDsa87).unwrap();
        let output_value = BLOCK_SUBSIDY / 2;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut genesis = Block::new(
            [0; 32],
            0,
            now,
            [0xff; 32],
            0,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![
                    TxOutput {
                        address: small_key.address(),
                        amount: output_value,
                    },
                    TxOutput {
                        address: large_key.address(),
                        amount: output_value,
                    },
                ],
            },
            vec![],
        )
        .unwrap();
        genesis.mine(&node.randomx, 1).unwrap();
        let coinbase_id = genesis.coinbase.txid().unwrap();
        node.submit_block(genesis).unwrap();

        let make_transaction = |output_index, signer: &KeyPair, fee| {
            Transaction::sign(
                &[OutPoint {
                    transaction_id: coinbase_id,
                    output_index,
                }],
                vec![TxOutput {
                    address: signer.address(),
                    amount: output_value - fee,
                }],
                &[signer],
            )
            .unwrap()
        };
        let small_transaction = make_transaction(0, &small_key, 1_000);
        let large_transaction = make_transaction(1, &large_key, 1_000);
        assert!(
            small_transaction.encoded_size().unwrap() < large_transaction.encoded_size().unwrap()
        );
        let small_id = node.submit_transaction(small_transaction.clone()).unwrap();
        let large_id = node.submit_transaction(large_transaction.clone()).unwrap();
        let initial_selection = node
            .select_mempool_transactions(crate::block::MAX_BLOCK_SIZE)
            .unwrap();
        assert_eq!(initial_selection.transactions[0].txid().unwrap(), small_id);

        let replacement = make_transaction(1, &large_key, 3_000);
        let replacement_id = node.submit_transaction(replacement).unwrap();
        assert!(node.get_transaction(&large_id).is_none());
        assert!(node.get_transaction(&replacement_id).is_some());

        let underpriced = make_transaction(1, &large_key, 2_500);
        assert!(matches!(
            node.submit_transaction(underpriced),
            Err(NodeError::ReplacementFeeTooLow)
        ));
        assert!(node.get_transaction(&replacement_id).is_some());

        let selection = node
            .select_mempool_transactions(crate::block::MAX_BLOCK_SIZE)
            .unwrap();
        assert_eq!(selection.transactions[0].txid().unwrap(), replacement_id);
        assert_eq!(selection.total_fees, 4_000);
        assert!(selection.encoded_size >= selection.transactions.len() * 4);
        assert!(node.get_transaction(&small_id).is_some());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
