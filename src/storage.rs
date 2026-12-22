//! Append-only JSON block files used as the durable block archive.
//!
//! The node revalidates every stored block at startup and rebuilds its block,
//! transaction, fork, and UTXO indexes from the archive.

use std::{
    collections::HashSet,
    convert::Infallible,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use crate::{block::Block, crypto::Hash};
use thiserror::Error;

/// File-backed storage for all accepted blocks, including valid side branches.
#[derive(Clone, Debug)]
pub struct BlockStore {
    directory: PathBuf,
}

impl BlockStore {
    /// Opens or creates a block archive below `directory`.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, StoreError> {
        let directory = directory.as_ref().join("blocks");
        fs::create_dir_all(&directory)?;
        Ok(Self { directory })
    }

    /// Atomically writes a validated block under its consensus identifier.
    pub fn save(&self, block_id: &Hash, block: &Block) -> Result<(), StoreError> {
        self.initialize_arrival_order()?;
        let path = self.path_for(block_id);
        if !path.exists() {
            let temporary_path = path.with_extension("json.tmp");
            let bytes = serde_json::to_vec(block)?;
            let mut file = File::create(&temporary_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(temporary_path, path)?;
        }
        let order_path = self.order_path();
        let mut order = Vec::new();
        if order_path.exists() {
            File::open(&order_path)?.read_to_end(&mut order)?;
            let (_, remainder) = order.as_chunks::<32>();
            if !remainder.is_empty() {
                return Err(StoreError::CorruptArrivalOrder);
            }
        }
        let (saved_ids, _) = order.as_chunks::<32>();
        if !saved_ids.iter().any(|saved_id| saved_id == block_id) {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(order_path)?;
            file.write_all(block_id)?;
            file.sync_all()?;
        }
        Ok(())
    }

    /// Reads archived blocks in acceptance order, then legacy unordered files.
    ///
    /// A malformed or unreadable file is returned as an error rather than
    /// silently omitted from the reconstructed chain.
    pub fn load_all(&self) -> Result<Vec<Block>, StoreError> {
        let mut blocks = Vec::new();
        match self.visit_blocks(|block| {
            blocks.push(block);
            Ok::<(), Infallible>(())
        })? {
            Ok(()) => Ok(blocks),
            Err(never) => match never {},
        }
    }

    /// Reads blocks one at a time in acceptance order.
    ///
    /// The nested result distinguishes archive failures from errors returned
    /// by the visitor, without buffering the complete archive in memory.
    pub fn visit_blocks<E>(
        &self,
        mut visitor: impl FnMut(Block) -> Result<(), E>,
    ) -> Result<Result<(), E>, StoreError> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry.path().extension().is_some_and(|ext| ext == "json")
            {
                paths.push(entry.path());
            }
        }
        paths.sort();

        let mut ordered_files = HashSet::new();
        let order_path = self.order_path();
        if order_path.exists() {
            let order = fs::read(order_path)?;
            let (block_ids, remainder) = order.as_chunks::<32>();
            if !remainder.is_empty() {
                return Err(StoreError::CorruptArrivalOrder);
            }
            for block_id in block_ids {
                let mut id = [0; 32];
                id.copy_from_slice(block_id);
                let path = self.path_for(&id);
                let bytes = fs::read(&path).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        StoreError::MissingOrderedBlock(encode_hex(&id))
                    } else {
                        StoreError::Io(error)
                    }
                })?;
                let block = serde_json::from_slice(&bytes)?;
                if let Err(error) = visitor(block) {
                    return Ok(Err(error));
                }
                ordered_files.insert(path);
            }
        }
        let mut unordered = Vec::new();
        for path in paths {
            if ordered_files.contains(&path) {
                continue;
            }
            let bytes = fs::read(path)?;
            unordered.push(serde_json::from_slice(&bytes)?);
        }
        unordered.sort_by(|left: &Block, right: &Block| {
            left.coinbase
                .height
                .cmp(&right.coinbase.height)
                .then_with(|| left.header.previous_block.cmp(&right.header.previous_block))
                .then_with(|| left.header.merkle_root.cmp(&right.header.merkle_root))
        });
        for block in unordered {
            if let Err(error) = visitor(block) {
                return Ok(Err(error));
            }
        }
        Ok(Ok(()))
    }

    fn order_path(&self) -> PathBuf {
        self.directory.join("arrival-order.bin")
    }

    fn initialize_arrival_order(&self) -> Result<(), StoreError> {
        let order_path = self.order_path();
        if order_path.exists() {
            return Ok(());
        }

        let mut entries: Vec<(PathBuf, Block, Hash)> = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_file() && path.extension().is_some_and(|ext| ext == "json") {
                let bytes = fs::read(&path)?;
                let block: Block = serde_json::from_slice(&bytes)?;
                let block_id = hash_from_path(&path)?;
                entries.push((path, block, block_id));
            }
        }
        entries.sort_by(|(left_path, left, _), (right_path, right, _)| {
            left.coinbase
                .height
                .cmp(&right.coinbase.height)
                .then_with(|| left.header.previous_block.cmp(&right.header.previous_block))
                .then_with(|| left.header.merkle_root.cmp(&right.header.merkle_root))
                .then_with(|| left_path.cmp(right_path))
        });

        let mut file = File::create(order_path)?;
        for (_, _, block_id) in entries {
            file.write_all(&block_id)?;
        }
        file.sync_all()?;
        Ok(())
    }

    fn path_for(&self, block_id: &Hash) -> PathBuf {
        self.directory
            .join(format!("{}.json", encode_hex(block_id)))
    }
}

fn hash_from_path(path: &Path) -> Result<Hash, StoreError> {
    let filename = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| StoreError::InvalidBlockFilename(path.display().to_string()))?;
    let bytes = filename.as_bytes();
    if bytes.len() != 64 {
        return Err(StoreError::InvalidBlockFilename(filename.to_owned()));
    }
    let mut hash = [0; 32];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(pair[0])
            .ok_or_else(|| StoreError::InvalidBlockFilename(filename.to_owned()))?;
        let low = hex_nibble(pair[1])
            .ok_or_else(|| StoreError::InvalidBlockFilename(filename.to_owned()))?;
        hash[index] = high << 4 | low;
    }
    Ok(hash)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// File archive failures.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Operating-system file access failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A stored block could not be encoded or decoded.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// The persisted block arrival log has an incomplete hash record.
    #[error("corrupt block arrival-order log")]
    CorruptArrivalOrder,
    /// The arrival-order log refers to a missing block file.
    #[error("arrival-order log refers to missing block {0}")]
    MissingOrderedBlock(String),
    /// A legacy archive contains a block file with a non-hash filename.
    #[error("invalid block filename {0}")]
    InvalidBlockFilename(String),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block::{CoinbaseTransaction, DEFAULT_TARGET},
        crypto::{Address, SignatureSuite},
        transaction::TxOutput,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn file_store_round_trips_blocks_in_acceptance_order() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-store-{}-{nonce}",
            std::process::id()
        ));
        let store = BlockStore::open(&root).unwrap();
        let block = Block::new(
            [0; 32],
            0,
            1,
            DEFAULT_TARGET,
            0,
            CoinbaseTransaction {
                height: 0,
                outputs: vec![TxOutput {
                    address: Address {
                        suite: SignatureSuite::MlDsa44,
                        public_key_hash: [1; 32],
                    },
                    amount: 1,
                }],
            },
            vec![],
        )
        .unwrap();
        let mut later = block.clone();
        later.header.timestamp = 2;
        store.save(&[42; 32], &block).unwrap();
        store.save(&[41; 32], &later).unwrap();
        assert_eq!(
            store.load_all().unwrap(),
            vec![block.clone(), later.clone()]
        );

        fs::remove_file(root.join("blocks").join("arrival-order.bin")).unwrap();
        let mut newest = block.clone();
        newest.header.timestamp = 3;
        store.save(&[40; 32], &newest).unwrap();
        assert_eq!(store.load_all().unwrap(), vec![later, block, newest]);
        fs::remove_dir_all(root).unwrap();
    }
}
