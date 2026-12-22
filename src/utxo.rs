//! Durable best-chain UTXO state backed by redb.

use std::{
    fmt, fs,
    path::{Path, PathBuf},
};

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use thiserror::Error;

use crate::{
    chain::UtxoOperation,
    crypto::{Address, Hash, SignatureSuite},
    transaction::{OutPoint, TxOutput},
};

const UTXOS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const METADATA: TableDefinition<&str, &[u8]> = TableDefinition::new("metadata");
const TIP_KEY: &str = "best_chain_tip";
const FORMAT_VERSION_KEY: &str = "format_version";
const FORMAT_VERSION: &[u8] = &[1];
const OUTPOINT_SIZE: usize = 36;
const OUTPUT_SIZE: usize = 49;

/// Persistent materialized UTXO set for the selected best-work chain.
pub struct UtxoStore {
    database: Database,
    path: PathBuf,
}

impl fmt::Debug for UtxoStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UtxoStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl UtxoStore {
    /// Opens or creates the UTXO database inside the node data directory.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, UtxoStoreError> {
        fs::create_dir_all(directory.as_ref())?;
        let path = directory.as_ref().join("utxo.redb");
        let database = Database::create(&path).map_err(database_error)?;
        let write = database.begin_write().map_err(database_error)?;
        {
            let _utxos = write.open_table(UTXOS).map_err(database_error)?;
            let _metadata = write.open_table(METADATA).map_err(database_error)?;
        }
        write.commit().map_err(database_error)?;
        Ok(Self { database, path })
    }

    /// Atomically applies a canonical-chain transition and records its new tip.
    pub(crate) fn apply(
        &self,
        operations: &[UtxoOperation],
        tip: Option<Hash>,
    ) -> Result<(), UtxoStoreError> {
        let write = self.database.begin_write().map_err(database_error)?;
        {
            let mut utxos = write.open_table(UTXOS).map_err(database_error)?;
            for operation in operations {
                match operation {
                    UtxoOperation::Remove(outpoint, expected) => {
                        let removed = utxos
                            .remove(outpoint_key(outpoint).as_slice())
                            .map_err(database_error)?;
                        let Some(removed) = removed else {
                            return Err(UtxoStoreError::MissingOutput);
                        };
                        if decode_output(removed.value())? != *expected {
                            return Err(UtxoStoreError::OutputMismatch);
                        }
                    }
                    UtxoOperation::Insert(outpoint, output) => {
                        let key = outpoint_key(outpoint);
                        let value = encode_output(output);
                        let previous = utxos
                            .insert(key.as_slice(), value.as_slice())
                            .map_err(database_error)?;
                        if previous.is_some() {
                            return Err(UtxoStoreError::DuplicateOutput);
                        }
                    }
                }
            }
        }
        {
            let mut metadata = write.open_table(METADATA).map_err(database_error)?;
            metadata
                .insert(FORMAT_VERSION_KEY, FORMAT_VERSION)
                .map_err(database_error)?;
            match tip {
                Some(tip) => {
                    metadata
                        .insert(TIP_KEY, tip.as_slice())
                        .map_err(database_error)?;
                }
                None => {
                    metadata.remove(TIP_KEY).map_err(database_error)?;
                }
            }
        }
        write.commit().map_err(database_error)?;
        Ok(())
    }

    /// Rebuilds the database from a validated chain in one atomic transaction.
    pub(crate) fn replace_all<'a>(
        &self,
        entries: impl Iterator<Item = (&'a OutPoint, &'a TxOutput)>,
        tip: Option<Hash>,
    ) -> Result<(), UtxoStoreError> {
        let write = self.database.begin_write().map_err(database_error)?;
        {
            let mut utxos = write.open_table(UTXOS).map_err(database_error)?;
            utxos.retain(|_, _| false).map_err(database_error)?;
            for (outpoint, output) in entries {
                let key = outpoint_key(outpoint);
                let value = encode_output(output);
                utxos
                    .insert(key.as_slice(), value.as_slice())
                    .map_err(database_error)?;
            }
        }
        {
            let mut metadata = write.open_table(METADATA).map_err(database_error)?;
            metadata
                .insert(FORMAT_VERSION_KEY, FORMAT_VERSION)
                .map_err(database_error)?;
            match tip {
                Some(tip) => {
                    metadata
                        .insert(TIP_KEY, tip.as_slice())
                        .map_err(database_error)?;
                }
                None => {
                    metadata.remove(TIP_KEY).map_err(database_error)?;
                }
            }
        }
        write.commit().map_err(database_error)?;
        Ok(())
    }

    /// Checks whether persisted state describes the reconstructed chain tip.
    pub(crate) fn matches_chain_state(
        &self,
        tip: Option<Hash>,
        utxo_count: usize,
        is_expected: impl Fn(&OutPoint, &TxOutput) -> bool,
    ) -> Result<bool, UtxoStoreError> {
        let read = self.database.begin_read().map_err(database_error)?;
        let utxos = read.open_table(UTXOS).map_err(database_error)?;
        if Some(utxos.len().map_err(database_error)?) != u64::try_from(utxo_count).ok() {
            return Ok(false);
        }
        for entry in utxos.iter().map_err(database_error)? {
            let (key, value) = entry.map_err(database_error)?;
            let outpoint = decode_outpoint(key.value())?;
            let output = decode_output(value.value())?;
            if !is_expected(&outpoint, &output) {
                return Ok(false);
            }
        }
        let metadata = read.open_table(METADATA).map_err(database_error)?;
        if metadata
            .get(FORMAT_VERSION_KEY)
            .map_err(database_error)?
            .is_none_or(|version| version.value() != FORMAT_VERSION)
        {
            return Ok(false);
        }
        let stored_tip = match metadata.get(TIP_KEY).map_err(database_error)? {
            Some(value) => {
                let bytes = value.value();
                if bytes.len() != 32 {
                    return Ok(false);
                }
                let mut hash = [0; 32];
                hash.copy_from_slice(bytes);
                Some(hash)
            }
            None => None,
        };
        Ok(stored_tip == tip)
    }

    /// Reads one output from the persistent best-chain UTXO set.
    pub fn get(&self, outpoint: &OutPoint) -> Result<Option<TxOutput>, UtxoStoreError> {
        let read = self.database.begin_read().map_err(database_error)?;
        let utxos = read.open_table(UTXOS).map_err(database_error)?;
        let key = outpoint_key(outpoint);
        let output = utxos
            .get(key.as_slice())
            .map_err(database_error)?
            .map(|value| decode_output(value.value()))
            .transpose()?;
        Ok(output)
    }

    /// Returns the number of unspent outputs in the persistent set.
    pub fn len(&self) -> Result<u64, UtxoStoreError> {
        let read = self.database.begin_read().map_err(database_error)?;
        let utxos = read.open_table(UTXOS).map_err(database_error)?;
        utxos.len().map_err(database_error)
    }

    /// Whether the persistent UTXO set is empty.
    pub fn is_empty(&self) -> Result<bool, UtxoStoreError> {
        Ok(self.len()? == 0)
    }
}

fn outpoint_key(outpoint: &OutPoint) -> [u8; OUTPOINT_SIZE] {
    let mut key = [0; OUTPOINT_SIZE];
    key[..32].copy_from_slice(&outpoint.transaction_id);
    key[32..].copy_from_slice(&outpoint.output_index.to_le_bytes());
    key
}

fn decode_outpoint(bytes: &[u8]) -> Result<OutPoint, UtxoStoreError> {
    if bytes.len() != OUTPOINT_SIZE {
        return Err(UtxoStoreError::CorruptOutpoint);
    }
    let mut transaction_id = [0; 32];
    transaction_id.copy_from_slice(&bytes[..32]);
    let mut output_index = [0; 4];
    output_index.copy_from_slice(&bytes[32..]);
    Ok(OutPoint {
        transaction_id,
        output_index: u32::from_le_bytes(output_index),
    })
}

fn encode_output(output: &TxOutput) -> [u8; OUTPUT_SIZE] {
    let mut encoded = [0; OUTPUT_SIZE];
    encoded[0] = output.address.suite.wire_id();
    encoded[1..33].copy_from_slice(&output.address.public_key_hash);
    encoded[33..].copy_from_slice(&output.amount.to_le_bytes());
    encoded
}

fn decode_output(bytes: &[u8]) -> Result<TxOutput, UtxoStoreError> {
    if bytes.len() != OUTPUT_SIZE {
        return Err(UtxoStoreError::CorruptOutput);
    }
    let suite = SignatureSuite::from_wire_id(bytes[0]).ok_or(UtxoStoreError::CorruptOutput)?;
    let mut public_key_hash = [0; 32];
    public_key_hash.copy_from_slice(&bytes[1..33]);
    let mut amount = [0; 16];
    amount.copy_from_slice(&bytes[33..]);
    Ok(TxOutput {
        address: Address {
            suite,
            public_key_hash,
        },
        amount: u128::from_le_bytes(amount),
    })
}

fn database_error(error: impl fmt::Display) -> UtxoStoreError {
    UtxoStoreError::Database(error.to_string())
}

/// Persistent UTXO database failures.
#[derive(Debug, Error)]
pub enum UtxoStoreError {
    /// Filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// redb transaction or table operation failed.
    #[error("UTXO database error: {0}")]
    Database(String),
    /// A persisted output could not be decoded.
    #[error("UTXO database contains a malformed output")]
    CorruptOutput,
    /// A persisted outpoint could not be decoded.
    #[error("UTXO database contains a malformed outpoint")]
    CorruptOutpoint,
    /// A block transition attempted to spend an output absent from the database.
    #[error("UTXO database is missing an output required by a block transition")]
    MissingOutput,
    /// The stored output did not match the output consumed by a block transition.
    #[error("UTXO database output does not match the block transition")]
    OutputMismatch,
    /// A block transition attempted to create an already present outpoint.
    #[error("UTXO database already contains an output being inserted")]
    DuplicateOutput,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn database_applies_and_reverses_canonical_utxo_changes_atomically() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "pq-pow-blockchain-utxo-{}-{nonce}",
            std::process::id()
        ));
        let store = UtxoStore::open(&directory).unwrap();
        let old_outpoint = OutPoint {
            transaction_id: [1; 32],
            output_index: 0,
        };
        let new_outpoint = OutPoint {
            transaction_id: [2; 32],
            output_index: 1,
        };
        let old_output = TxOutput {
            address: Address {
                suite: SignatureSuite::MlDsa44,
                public_key_hash: [3; 32],
            },
            amount: 10,
        };
        let new_output = TxOutput {
            amount: 9,
            ..old_output
        };

        store
            .apply(
                &[UtxoOperation::Insert(old_outpoint, old_output)],
                Some([4; 32]),
            )
            .unwrap();
        assert!(
            store
                .apply(
                    &[UtxoOperation::Remove(
                        old_outpoint,
                        TxOutput {
                            amount: 11,
                            ..old_output
                        },
                    )],
                    Some([9; 32]),
                )
                .is_err()
        );
        assert_eq!(store.get(&old_outpoint).unwrap(), Some(old_output));
        store
            .apply(
                &[
                    UtxoOperation::Remove(old_outpoint, old_output),
                    UtxoOperation::Insert(new_outpoint, new_output),
                ],
                Some([5; 32]),
            )
            .unwrap();
        assert_eq!(store.get(&old_outpoint).unwrap(), None);
        assert_eq!(store.get(&new_outpoint).unwrap(), Some(new_output));
        assert_eq!(store.len().unwrap(), 1);

        store
            .apply(
                &[
                    UtxoOperation::Remove(new_outpoint, new_output),
                    UtxoOperation::Insert(old_outpoint, old_output),
                ],
                Some([4; 32]),
            )
            .unwrap();
        assert_eq!(store.get(&old_outpoint).unwrap(), Some(old_output));
        assert_eq!(store.get(&new_outpoint).unwrap(), None);
        assert!(
            store
                .matches_chain_state(Some([4; 32]), 1, |outpoint, output| {
                    *outpoint == old_outpoint && *output == old_output
                })
                .unwrap()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
}
