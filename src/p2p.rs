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

/// Messages supported by the node's JSON peer protocol.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum Message {
    /// Ask for the peer's selected best-work tip and cumulative work.
    GetTip,
    /// Ask for peer addresses known by the remote node.
    GetPeers,
    /// Ask a remote node to add this onion address to its peer cache.
    AnnounceOnionPeer {
        /// Public identifier of the consensus network.
        network_id: Hash,
        /// Onion service endpoint to share with network peers.
        peer: OnionPeerAddress,
    },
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
        /// Public IP addresses, capped together with onion addresses.
        peers: Vec<SocketAddr>,
        /// Tor v3 endpoints, capped together with public IP addresses.
        #[serde(default)]
        onion_peers: Vec<OnionPeerAddress>,
    },
    /// Result of a peer's onion endpoint announcement.
    OnionPeerAnnouncement {
        /// Public identifier of the consensus network.
        network_id: Hash,
        /// Whether the endpoint was accepted into the peer cache.
        accepted: bool,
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
    /// The peer closed the connection before sending a complete frame.
    #[error("peer closed the connection before sending a complete P2P frame")]
    TruncatedFrame,
    /// The peer sent a message type that does not answer the request.
    #[error("unexpected P2P response: {0}")]
    UnexpectedResponse(String),
    /// SOCKS5 negotiation or remote connection failed.
    #[error("SOCKS5 connection failed: {0}")]
    Socks5(String),
    /// A Tor v3 onion endpoint was malformed.
    #[error("invalid Tor v3 onion peer address")]
    InvalidOnionAddress,
}

/// A Tor v3 onion service endpoint shared through peer exchange.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct OnionPeerAddress {
    /// Lowercase 56-character v3 onion service name, without `.onion`.
    pub hostname: String,
    /// TCP service port.
    pub port: u16,
}

impl OnionPeerAddress {
    /// Parses a `hostname.onion:port` seed.
    pub fn parse_seed(seed: &str) -> Result<Self, P2pError> {
        let (hostname, port) = seed.rsplit_once(':').ok_or(P2pError::InvalidOnionAddress)?;
        let port = port
            .parse::<u16>()
            .map_err(|_| P2pError::InvalidOnionAddress)?;
        let hostname = hostname.to_ascii_lowercase();
        let hostname = hostname
            .strip_suffix(".onion")
            .ok_or(P2pError::InvalidOnionAddress)?;
        Self::new(hostname, port)
    }

    /// Creates a validated Tor v3 onion endpoint.
    pub fn new(hostname: impl Into<String>, port: u16) -> Result<Self, P2pError> {
        let hostname = hostname.into().to_ascii_lowercase();
        if port == 0
            || hostname.len() != 56
            || !hostname
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        {
            return Err(P2pError::InvalidOnionAddress);
        }
        Ok(Self { hostname, port })
    }

    /// Whether this endpoint has a valid hostname and nonzero port.
    pub fn is_valid(&self) -> bool {
        Self::new(&self.hostname, self.port).is_ok()
    }

    /// Full onion hostname including the `.onion` suffix.
    pub fn onion_hostname(&self) -> String {
        format!("{}.onion", self.hostname)
    }
}

impl std::fmt::Display for OnionPeerAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.onion:{}", self.hostname, self.port)
    }
}

/// A synchronous client for one-message-per-connection peers.
#[derive(Clone, Debug)]
pub struct P2pClient {
    target: P2pTarget,
}

#[derive(Clone, Debug)]
enum P2pTarget {
    Socket(SocketAddr),
    ProxiedSocket {
        proxy: SocketAddr,
        address: SocketAddr,
    },
    Onion {
        proxy: SocketAddr,
        peer: OnionPeerAddress,
    },
}

impl P2pClient {
    /// Creates a client for a peer socket address.
    pub const fn new(address: SocketAddr) -> Self {
        Self {
            target: P2pTarget::Socket(address),
        }
    }

    /// Creates a client for an onion peer using a local SOCKS5 proxy.
    pub fn through_socks5(proxy: SocketAddr, peer: OnionPeerAddress) -> Self {
        Self {
            target: P2pTarget::Onion { proxy, peer },
        }
    }

    /// Creates a client for an IP peer through a local SOCKS5 proxy.
    pub const fn socket_through_socks5(proxy: SocketAddr, address: SocketAddr) -> Self {
        Self {
            target: P2pTarget::ProxiedSocket { proxy, address },
        }
    }

    /// Sends one request and reads its response.
    pub fn request(&self, message: &Message) -> Result<Message, P2pError> {
        let mut stream = match &self.target {
            P2pTarget::Socket(address) => TcpStream::connect_timeout(address, REQUEST_TIMEOUT)?,
            P2pTarget::ProxiedSocket { proxy, address } => {
                connect_socket_through_socks5(*proxy, *address)?
            }
            P2pTarget::Onion { proxy, peer } => connect_onion_through_socks5(*proxy, peer)?,
        };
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

fn connect_onion_through_socks5(
    proxy: SocketAddr,
    peer: &OnionPeerAddress,
) -> Result<TcpStream, P2pError> {
    if !peer.is_valid() {
        return Err(P2pError::InvalidOnionAddress);
    }
    let hostname = peer.onion_hostname();
    let hostname = hostname.as_bytes();
    let hostname_len = u8::try_from(hostname.len()).map_err(|_| P2pError::InvalidOnionAddress)?;
    let mut request = vec![5, 1, 0, 3, hostname_len];
    request.extend_from_slice(hostname);
    request.extend_from_slice(&peer.port.to_be_bytes());
    connect_through_socks5(proxy, &request)
}

fn connect_socket_through_socks5(
    proxy: SocketAddr,
    address: SocketAddr,
) -> Result<TcpStream, P2pError> {
    let mut request = match address.ip() {
        std::net::IpAddr::V4(ip) => {
            let mut request = vec![5, 1, 0, 1];
            request.extend_from_slice(&ip.octets());
            request
        }
        std::net::IpAddr::V6(ip) => {
            let mut request = vec![5, 1, 0, 4];
            request.extend_from_slice(&ip.octets());
            request
        }
    };
    request.extend_from_slice(&address.port().to_be_bytes());
    connect_through_socks5(proxy, &request)
}

fn connect_through_socks5(proxy: SocketAddr, request: &[u8]) -> Result<TcpStream, P2pError> {
    let mut stream = TcpStream::connect_timeout(&proxy, REQUEST_TIMEOUT)?;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    stream.write_all(&[5, 1, 0])?;
    let mut method_response = [0; 2];
    stream.read_exact(&mut method_response)?;
    if method_response != [5, 0] {
        return Err(P2pError::Socks5(
            "proxy does not accept unauthenticated SOCKS5 connections".into(),
        ));
    }

    stream.write_all(request)?;

    let mut response = [0; 4];
    stream.read_exact(&mut response)?;
    if response[0] != 5 {
        return Err(P2pError::Socks5(
            "proxy returned an invalid SOCKS version".into(),
        ));
    }
    if response[1] != 0 {
        let reason = match response[1] {
            1 => "general failure",
            2 => "connection not allowed by the proxy ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command unsupported",
            8 => "address type unsupported",
            _ => "unknown SOCKS5 failure",
        };
        return Err(P2pError::Socks5(format!(
            "proxy rejected the connection: {reason} (status {})",
            response[1]
        )));
    }
    match response[3] {
        1 => {
            let mut bound_address = [0; 6];
            stream.read_exact(&mut bound_address)?;
        }
        3 => {
            let mut length = [0; 1];
            stream.read_exact(&mut length)?;
            let mut bound_address = vec![0; usize::from(length[0]) + 2];
            stream.read_exact(&mut bound_address)?;
        }
        4 => {
            let mut bound_address = [0; 18];
            stream.read_exact(&mut bound_address)?;
        }
        address_type => {
            return Err(P2pError::Socks5(format!(
                "proxy returned unsupported address type {address_type}"
            )));
        }
    }
    Ok(stream)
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
    read_frame_bytes(stream, &mut length_bytes)?;
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_P2P_MESSAGE_SIZE {
        return Err(P2pError::InvalidFrameLength(length));
    }
    let mut payload = vec![0u8; length];
    read_frame_bytes(stream, &mut payload)?;
    Ok(serde_json::from_slice(&payload)?)
}

fn read_frame_bytes(stream: &mut impl Read, buffer: &mut [u8]) -> Result<(), P2pError> {
    stream.read_exact(buffer).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            P2pError::TruncatedFrame
        } else {
            P2pError::Io(error)
        }
    })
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
    use std::{net::TcpListener, thread};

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
    fn onion_peer_addresses_require_v3_hostnames_and_nonzero_ports() {
        let host = "a".repeat(56);
        let peer = OnionPeerAddress::parse_seed(&format!("{host}.onion:18444")).unwrap();
        assert_eq!(peer.hostname, host);
        assert_eq!(peer.port, 18_444);
        assert!(OnionPeerAddress::parse_seed("short.onion:18444").is_err());
        assert!(OnionPeerAddress::parse_seed(&format!("{}.onion:0", "a".repeat(56))).is_err());
    }

    #[test]
    fn socks5_passes_the_onion_hostname_to_the_proxy_without_local_resolution() {
        let peer = OnionPeerAddress::new("a".repeat(56), 18_444).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();

            let mut request = [0; 5];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 3]);
            let mut hostname = vec![0; usize::from(request[4])];
            stream.read_exact(&mut hostname).unwrap();
            assert_eq!(hostname, format!("{}.onion", "a".repeat(56)).as_bytes());
            let mut port = [0; 2];
            stream.read_exact(&mut port).unwrap();
            assert_eq!(u16::from_be_bytes(port), 18_444);
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        });

        let stream = connect_onion_through_socks5(proxy, &peer).unwrap();
        drop(stream);
        server.join().unwrap();
    }

    #[test]
    fn socks5_can_tunnel_public_ip_peers_too() {
        let address: SocketAddr = "198.51.100.27:18444".parse().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).unwrap();
            stream.write_all(&[5, 0]).unwrap();

            let mut request = [0; 10];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 1]);
            assert_eq!(&request[4..8], &[198, 51, 100, 27]);
            assert_eq!(u16::from_be_bytes([request[8], request[9]]), 18_444);
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        });

        let stream = connect_socket_through_socks5(proxy, address).unwrap();
        drop(stream);
        server.join().unwrap();
    }

    #[test]
    fn onion_peer_exchange_is_backward_compatible_with_old_peer_lists() {
        let peer = OnionPeerAddress::new("a".repeat(56), 18_444).unwrap();
        let message = Message::Peers {
            network_id: *NETWORK_ID,
            peers: Vec::new(),
            onion_peers: vec![peer.clone()],
        };
        let mut encoded = Vec::new();
        write_message(&mut encoded, &message).unwrap();
        assert!(matches!(
            read_message(&mut encoded.as_slice()).unwrap(),
            Message::Peers { onion_peers, .. } if onion_peers == vec![peer]
        ));

        let legacy = serde_json::json!({
            "type": "peers",
            "payload": {
                "network_id": *NETWORK_ID,
                "peers": []
            }
        });
        assert!(matches!(
            serde_json::from_value::<Message>(legacy).unwrap(),
            Message::Peers { onion_peers, .. } if onion_peers.is_empty()
        ));
    }

    #[test]
    fn protocol_rejects_empty_and_oversized_frames() {
        assert!(matches!(
            read_message(&mut &[0, 0, 0, 0][..]),
            Err(P2pError::InvalidFrameLength(0))
        ));
        assert!(matches!(
            read_message(&mut &[1, 0][..]),
            Err(P2pError::TruncatedFrame)
        ));
        assert!(matches!(
            read_message(&mut &[5, 0, 0, 0, b'{'][..]),
            Err(P2pError::TruncatedFrame)
        ));
        let oversized = (MAX_P2P_MESSAGE_SIZE as u32 + 1).to_le_bytes();
        assert!(matches!(
            read_message(&mut oversized.as_slice()),
            Err(P2pError::InvalidFrameLength(_))
        ));
    }
}
