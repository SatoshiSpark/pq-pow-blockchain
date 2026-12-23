//! A documented prototype of a post-quantum, proof-of-work UTXO blockchain.
//!
//! The crate provides canonical transaction/block encodings, PQ key-hash
//! outputs, signature verification, RandomX hashing, Merkle commitments, and
//! sequential UTXO consensus validation. It is an educational starting point,
//! not production-ready consensus software; see the repository README for
//! current limitations and protocol decisions.

pub mod block;
pub mod chain;
pub mod crypto;
pub mod miner;
pub mod node;
pub mod nostr_discovery;
pub mod p2p;
pub mod storage;
pub mod transaction;
pub mod utxo;
pub mod wallet;

pub use block::{
    Block, BlockHeader, CoinbaseTransaction, NETWORK_ID, NETWORK_ID_LABEL, RandomXEngine,
    RandomXMode,
};
pub use chain::{BlockAcceptance, Blockchain, ChainError, ConsensusParams, StoredTransaction};
pub use crypto::{Address, Hash, KeyPair, SignatureSuite};
pub use miner::{
    MinerError, MinerEvent, PayoutProvider, WeightedPayoutProvider, build_candidate_block,
    run_miner, run_miner_with_shutdown,
};
pub use node::{MempoolSelection, Node, NodeError};
pub use p2p::{
    AddressActivity, AddressSummary, AddressUtxo, BlockTemplate, MAX_ADDRESS_PAGE_SIZE,
    MempoolTransaction, Message as P2pMessage, OnionPeerAddress, P2pClient, P2pError,
    TemplateTransaction,
};
pub use storage::{BlockStore, StoreError};
pub use transaction::{
    AmountError, BASE_UNITS_PER_COIN, DECIMAL_PLACES, OutPoint, Transaction, TxInput, TxOutput,
    format_coin_amount, parse_coin_amount,
};
pub use utxo::{UtxoStore, UtxoStoreError};
pub use wallet::{FeePolicy, Wallet, WalletError, WalletPayment};
