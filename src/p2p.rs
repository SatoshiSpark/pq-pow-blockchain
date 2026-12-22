//! Small request/response TCP protocol for block and transaction exchange.
//!
//! Each connection carries one JSON message, framed by a four-byte little-
//! endian payload length. Consensus objects continue to use their separate,
//! canonical binary encoding for hashes and size accounting.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    block::Block,
    chain::{BlockAcceptance, StoredTransaction},
    crypto::{Address, Hash},
    transaction::{OutPoint, Transaction, TxOutput},
};

/// Maximum encoded P2P frame size, including JSON formatting.
pub const MAX_P2P_MESSAGE_SIZE: usize = 64 * 1024 * 1024;
/// Maximum number of blocks returned by one chain-range request.
pub const MAX_BLOCKS_PER_RESPONSE: usize = 1;
/// Maximum number of peer addresses shared in one response.
pub const MAX_PEERS_PER_RESPONSE: usize = 32;
/// Maximum number of address UTXOs or history entries returned by one request.
pub const MAX_ADDRESS_PAGE_SIZE: u16 = 100;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Messages supported by the initial peer protocol.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum Message {
    /// Ask for the peer's selected best-work tip and cumulative work.
    GetTip,
    /// Ask for peer addresses known by the remote node.
    GetPeers,
    /// Ask for the confirmed and currently available balance for an address.
    GetAddressSummary {
        /// Address to inspect.
        address: Address,
    },
    /// Ask for a page of currently unspent outputs for an address.
    GetAddressUtxos {
        /// Address to inspect.
        address: Address,
        /// Zero-based item offset.
        offset: u64,
        /// Requested page size, capped by [`MAX_ADDRESS_PAGE_SIZE`].
        limit: u16,
    },
    /// Ask for a page of canonical-chain activity for an address.
    GetAddressHistory {
        /// Address to inspect.
        address: Address,
        /// Zero-based item offset.
        offset: u64,
        /// Requested page size, capped by [`MAX_ADDRESS_PAGE_SIZE`].
        limit: u16,
    },
    /// Ask for the node's current unconfirmed mempool transactions.
    GetMempool,
    /// Candidate peer addresses; they are untrusted and must be validated.
    Peers {
        /// Public identifier of the consensus network.
        network_id: Hash,
        /// Addresses, capped by [`MAX_PEERS_PER_RESPONSE`].
        peers: Vec<SocketAddr>,
    },
    /// Confirmed and mempool-unreserved balance summary for an address.
    AddressSummaryData {
        /// Current summary, including zero balances.
        summary: AddressSummary,
    },
    /// One page of current unspent outputs for an address.
    AddressUtxosData {
        /// Address queried.
        address: Address,
        /// Offset used for this page.
        offset: u64,
        /// Total number of results across all pages.
        total: u64,
        /// Returned UTXOs.
        utxos: Vec<AddressUtxo>,
    },
    /// One page of canonical-chain activity for an address.
    AddressHistoryData {
        /// Address queried.
        address: Address,
        /// Offset used for this page.
        offset: u64,
        /// Total number of results across all pages.
        total: u64,
        /// Returned activities, newest first.
        entries: Vec<AddressActivity>,
    },
    /// Compact summaries of current mempool transactions, fee-rate ordered.
    MempoolData {
        /// At most the node's configured mempool capacity.
        transactions: Vec<MempoolTransaction>,
    },
    /// Ask for a block template, optionally reusing a known template ID.
    GetTemplate {
        /// Previous template ID; the node may respond without resending candidates.
        known_template_id: Option<Hash>,
    },
    /// Template response. `None` means the supplied template ID is still current.
    TemplateData {
        /// Current template, omitted when unchanged.
        template: Option<BlockTemplate>,
    },
    /// Best-work tip information; an empty node returns no height or ID.
    Tip {
        /// Public identifier of the consensus network.
        network_id: Hash,
        /// Height of the current tip, when the node has a chain.
        height: Option<u64>,
        /// RandomX ID of the current tip.
        block_id: Option<Hash>,
        /// Cumulative work encoded as lowercase hexadecimal.
        cumulative_work: String,
    },
    /// Request a block by its consensus ID.
    GetBlock {
        /// Requested RandomX block ID.
        block_id: Hash,
    },
    /// Optional block data for a block lookup.
    BlockData {
        /// The block, if known.
        block: Option<Block>,
    },
    /// Request historical transaction or coinbase data by ID.
    GetTransaction {
        /// Requested transaction ID.
        txid: Hash,
    },
    /// Optional transaction data for a lookup.
    TransactionData {
        /// The transaction, if known.
        transaction: Option<StoredTransaction>,
        /// Confirmations on the current best-work chain, including its own block.
        /// `None` means the transaction is not confirmed on that chain.
        confirmations: Option<u64>,
        /// Validated input-minus-output fee for ordinary transactions.
        #[serde(default)]
        fee: Option<u128>,
    },
    /// Request canonical best-work blocks starting at a height.
    GetBlocks {
        /// First requested height, inclusive.
        start_height: u64,
        /// Requested block count, from one through the protocol maximum.
        count: u8,
    },
    /// Canonical blocks in ascending height order.
    Blocks {
        /// Height of the first returned block.
        start_height: u64,
        /// Returned blocks, possibly fewer than requested at the chain tip.
        blocks: Vec<Block>,
    },
    /// Submit a candidate block for full consensus validation.
    SubmitBlock {
        /// Candidate block.
        block: Block,
    },
    /// Submit a candidate transaction for UTXO/signature validation.
    SubmitTransaction {
        /// Candidate transaction.
        transaction: Transaction,
    },
    /// A block or transaction was accepted.
    Accepted {
        /// `"block"` or `"transaction"`.
        object: String,
        /// Consensus transaction or block ID.
        id: Hash,
        /// Height for a block; omitted for a mempool transaction.
        height: Option<u64>,
        /// Whether a block currently belongs to the best-work chain.
        is_best_chain: Option<bool>,
        /// Cumulative chainwork for a block.
        cumulative_work: Option<String>,
        /// Best-effort peer relay failures, if any.
        relay_failures: Vec<String>,
    },
    /// Request was rejected, including a consensus or policy reason.
    Rejected {
        /// Human-readable rejection reason.
        reason: String,
    },
}

/// One validated mempool transaction offered for block construction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TemplateTransaction {
    /// Transaction identifier.
    pub txid: Hash,
    /// Candidate transaction.
    pub transaction: Transaction,
    /// Input value minus output value.
    pub fee: u128,
    /// Canonical serialized transaction size in bytes.
    pub serialized_size: u64,
}

/// Compact summary for a transaction currently in a node's mempool.
///
/// Full transaction details can be fetched separately by its transaction ID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MempoolTransaction {
    /// Transaction identifier; fetch details with `GetTransaction`.
    pub txid: Hash,
    /// Input value minus output value.
    pub fee: u128,
    /// Canonical serialized transaction size in bytes.
    pub serialized_size: u64,
}

/// Address balance and result counts on the canonical chain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AddressSummary {
    /// Address queried.
    pub address: Address,
    /// Sum of all currently unspent outputs for the address.
    pub confirmed_balance: u128,
    /// Confirmed balance excluding outputs currently reserved by mempool spends.
    pub available_balance: u128,
    /// Number of current unspent outputs.
    pub utxo_count: u64,
    /// Number of current unspent outputs not reserved by a mempool transaction.
    pub available_utxo_count: u64,
    /// Number of canonical-chain transactions that sent to or spent from this address.
    pub history_count: u64,
}

/// One current unspent output belonging to an address.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AddressUtxo {
    /// Output identifier.
    pub outpoint: OutPoint,
    /// Spendable value and destination.
    pub output: TxOutput,
    /// Height at which this output was created.
    pub created_height: u64,
    /// Whether this output was created by a coinbase.
    pub coinbase: bool,
    /// Whether a mempool transaction currently spends this output.
    pub reserved_by_mempool: bool,
}

/// One canonical-chain transaction involving an address.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AddressActivity {
    /// Transaction or coinbase identifier.
    pub txid: Hash,
    /// Canonical-chain height containing the transaction.
    pub height: u64,
    /// Whether this is a coinbase.
    pub coinbase: bool,
    /// Total value sent to this address by the transaction.
    pub received: u128,
    /// Total value this transaction spent from this address.
    pub spent: u128,
}

/// A node-provided block skeleton; the miner supplies the coinbase and nonce.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockTemplate {
    /// Consensus network identifier.
    pub network_id: Hash,
    /// Stable identifier for this parent and candidate set; excludes timestamp.
    pub template_id: Hash,
    /// Height to mine.
    pub height: u64,
    /// Current best-work parent, or all zeroes for a root block.
    pub previous_block: Hash,
    /// Suggested Unix timestamp.
    pub timestamp: u64,
    /// Required target.
    pub target: Hash,
    /// Fee-ranked transactions; the miner may omit candidates.
    pub candidates: Vec<TemplateTransaction>,
    /// Maximum encoded block size.
    pub max_block_size: u64,
    /// Fixed subsidy before included transaction fees.
    pub subsidy: u128,
}

/// Errors while framing or communicating with a peer.
#[derive(Debug, Error)]
pub enum P2pError {
    /// Socket read or write failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Message JSON was malformed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Frame length is zero, too large, or invalid.
    #[error("invalid P2P frame length {0}")]
    InvalidFrameLength(usize),
    /// The peer sent a message type that does not answer the request.
    #[error("unexpected P2P response: {0}")]
    UnexpectedResponse(String),
}

/// A synchronous client for one-message-per-connection peers.
#[derive(Clone, Debug)]
pub struct P2pClient {
    address: SocketAddr,
}

impl P2pClient {
    /// Creates a client for a peer socket address.
    pub const fn new(address: SocketAddr) -> Self {
        Self { address }
    }

    /// Sends one request and reads its response.
    pub fn request(&self, message: &Message) -> Result<Message, P2pError> {
        let mut stream = TcpStream::connect_timeout(&self.address, REQUEST_TIMEOUT)?;
        stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
        stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
        write_message(&mut stream, message)?;
        read_message(&mut stream)
    }

    /// Asks a peer for its current best-work tip.
    pub fn get_tip(&self) -> Result<Message, P2pError> {
        self.request(&Message::GetTip)
    }

    /// Requests a block template, optionally avoiding an unchanged response.
    pub fn get_template(&self, known_template_id: Option<Hash>) -> Result<Message, P2pError> {
        self.request(&Message::GetTemplate { known_template_id })
    }

    /// Requests the confirmed and available balance summary for an address.
    pub fn get_address_summary(&self, address: Address) -> Result<Message, P2pError> {
        self.request(&Message::GetAddressSummary { address })
    }

    /// Requests one page of unspent outputs for an address.
    pub fn get_address_utxos(
        &self,
        address: Address,
        offset: u64,
        limit: u16,
    ) -> Result<Message, P2pError> {
        self.request(&Message::GetAddressUtxos {
            address,
            offset,
            limit,
        })
    }

    /// Requests one page of canonical-chain activity for an address.
    pub fn get_address_history(
        &self,
        address: Address,
        offset: u64,
        limit: u16,
    ) -> Result<Message, P2pError> {
        self.request(&Message::GetAddressHistory {
            address,
            offset,
            limit,
        })
    }

    /// Requests the node's current unconfirmed mempool transactions.
    pub fn get_mempool(&self) -> Result<Message, P2pError> {
        self.request(&Message::GetMempool)
    }

    /// Submits a block to a peer.
    pub fn send_block(&self, block: Block) -> Result<Message, P2pError> {
        self.request(&Message::SubmitBlock { block })
    }

    /// Submits a transaction to a peer.
    pub fn send_transaction(&self, transaction: Transaction) -> Result<Message, P2pError> {
        self.request(&Message::SubmitTransaction { transaction })
    }

    /// Requests one block by ID.
    pub fn get_block(&self, block_id: Hash) -> Result<Message, P2pError> {
        self.request(&Message::GetBlock { block_id })
    }

    /// Requests transaction or coinbase data by transaction ID.
    pub fn get_transaction(&self, txid: Hash) -> Result<Message, P2pError> {
        self.request(&Message::GetTransaction { txid })
    }
}

/// Writes one length-prefixed JSON message.
pub fn write_message(stream: &mut impl Write, message: &Message) -> Result<(), P2pError> {
    let payload = serde_json::to_vec(message)?;
    if payload.is_empty() || payload.len() > MAX_P2P_MESSAGE_SIZE {
        return Err(P2pError::InvalidFrameLength(payload.len()));
    }
    let length =
        u32::try_from(payload.len()).map_err(|_| P2pError::InvalidFrameLength(payload.len()))?;
    stream.write_all(&length.to_le_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(())
}

/// Reads one length-prefixed JSON message without allocating beyond the frame cap.
pub fn read_message(stream: &mut impl Read) -> Result<Message, P2pError> {
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_P2P_MESSAGE_SIZE {
        return Err(P2pError::InvalidFrameLength(length));
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload)?;
    Ok(serde_json::from_slice(&payload)?)
}

impl From<BlockAcceptance> for Message {
    fn from(accepted: BlockAcceptance) -> Self {
        Self::Accepted {
            object: "block".into(),
            id: accepted.block_id,
            height: Some(accepted.height),
            is_best_chain: Some(accepted.is_best_chain),
            cumulative_work: Some(accepted.cumulative_work.to_str_radix(16)),
            relay_failures: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::NETWORK_ID;

    #[test]
    fn protocol_messages_round_trip_through_framing() {
        let message = Message::GetBlocks {
            start_height: 9,
            count: 8,
        };
        let mut encoded = Vec::new();
        write_message(&mut encoded, &message).unwrap();
        assert!(matches!(
            read_message(&mut encoded.as_slice()).unwrap(),
            Message::GetBlocks {
                start_height: 9,
                count: 8
            }
        ));
    }

    #[test]
    fn network_identity_is_publicly_committed_in_tip_messages() {
        let message = Message::Tip {
            network_id: *NETWORK_ID,
            height: None,
            block_id: None,
            cumulative_work: "0".into(),
        };
        let mut encoded = Vec::new();
        write_message(&mut encoded, &message).unwrap();
        assert!(matches!(
            read_message(&mut encoded.as_slice()).unwrap(),
            Message::Tip { network_id, .. } if network_id == *NETWORK_ID
        ));
    }

    #[test]
    fn protocol_rejects_empty_and_oversized_frames() {
        assert!(matches!(
            read_message(&mut &[0, 0, 0, 0][..]),
            Err(P2pError::InvalidFrameLength(0))
        ));
        let oversized = (MAX_P2P_MESSAGE_SIZE as u32 + 1).to_le_bytes();
        assert!(matches!(
            read_message(&mut oversized.as_slice()),
            Err(P2pError::InvalidFrameLength(_))
        ));
    }
}
