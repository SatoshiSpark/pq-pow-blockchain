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
    crypto::Hash,
    transaction::Transaction,
};

/// Maximum encoded P2P frame size, including JSON formatting.
pub const MAX_P2P_MESSAGE_SIZE: usize = 64 * 1024 * 1024;
/// Maximum number of blocks returned by one chain-range request.
pub const MAX_BLOCKS_PER_RESPONSE: usize = 1;
/// Maximum number of peer addresses shared in one response.
pub const MAX_PEERS_PER_RESPONSE: usize = 32;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Messages supported by the initial peer protocol.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum Message {
    /// Ask for the peer's selected best-work tip and cumulative work.
    GetTip,
    /// Ask for peer addresses known by the remote node.
    GetPeers,
    /// Candidate peer addresses; they are untrusted and must be validated.
    Peers {
        /// Public identifier of the consensus network.
        network_id: Hash,
        /// Addresses, capped by [`MAX_PEERS_PER_RESPONSE`].
        peers: Vec<SocketAddr>,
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
