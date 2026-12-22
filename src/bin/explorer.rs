use std::{
    collections::HashMap,
    env,
    fmt::Write as FmtWrite,
    net::{SocketAddr, ToSocketAddrs},
};

use pq_pow_blockchain::{
    Address, AddressActivity, AddressUtxo, Block, MAX_ADDRESS_PAGE_SIZE, NETWORK_ID, P2pClient,
    P2pError, P2pMessage, RandomXEngine, SignatureSuite, StoredTransaction, Transaction,
    block::{BlockError, RANDOMX_KEY},
    format_coin_amount,
    p2p::MAX_BLOCKS_PER_RESPONSE,
    transaction::TransactionError,
};
use thiserror::Error;
use tiny_http::{Header, Method, Response, Server, StatusCode};

const DEFAULT_NODE: &str = "127.0.0.1:18444";
const DEFAULT_BIND: &str = "127.0.0.1:8080";
const BLOCKS_PER_PAGE: u64 = 20;
const TRANSACTIONS_PER_PAGE: usize = 20;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mut node = DEFAULT_NODE.to_owned();
    let mut bind: SocketAddr = DEFAULT_BIND.parse()?;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            "--node" => node = required_value(&mut args, "--node")?,
            "--bind" => bind = required_value(&mut args, "--bind")?.parse()?,
            other => return Err(format!("unknown option {other:?}; use --help").into()),
        }
    }

    let node_address = node
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("node address {node:?} resolved to no endpoints"))?;
    if !bind.ip().is_loopback() {
        eprintln!("Warning: explorer is bound to {bind}; its pages have no authentication.");
    }
    let explorer = Explorer::new(node_address)?;
    explorer.tip()?;
    let server =
        Server::http(bind.to_string()).map_err(|error| ExplorerError::Server(error.to_string()))?;
    eprintln!("Explorer listening at http://{bind}/ (node: {node_address})");
    for request in server.incoming_requests() {
        let response = if request.method() == &Method::Get {
            let (status, body) = explorer.render_url(request.url());
            Response::from_string(body).with_status_code(StatusCode(status))
        } else {
            Response::from_string(page(
                "Method not allowed",
                "<p>This read-only explorer supports GET requests only.</p>",
            ))
            .with_status_code(StatusCode(405))
        };
        let response = response.with_header(
            Header::from_bytes("Content-Type", "text/html; charset=utf-8")
                .expect("static response header is valid"),
        );
        request.respond(response)?;
    }
    Ok(())
}

fn required_value(
    args: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value").into())
}

fn print_usage() {
    println!("pq-pow-explorer [--node HOST:PORT] [--bind IP:PORT]");
    println!("Defaults: node={DEFAULT_NODE}, bind={DEFAULT_BIND}.");
    println!(
        "The browser UI is read-only. Keep it bound to loopback unless you add network access controls."
    );
}

struct Explorer {
    client: P2pClient,
    randomx: RandomXEngine,
}

#[derive(Debug, Error)]
enum ExplorerError {
    #[error(transparent)]
    P2p(#[from] P2pError),
    #[error(transparent)]
    Block(#[from] BlockError),
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    #[error("{0}")]
    Invalid(String),
    #[error("could not start explorer server: {0}")]
    Server(String),
}

#[derive(Debug, Eq, PartialEq)]
enum Route {
    Home,
    Blocks {
        before: Option<u64>,
    },
    Transactions {
        cursor: Option<TransactionCursor>,
    },
    Block {
        hash: [u8; 32],
    },
    Transaction {
        txid: [u8; 32],
    },
    Address {
        address: Address,
        utxo_offset: u64,
        history_offset: u64,
    },
    Mempool,
    NotFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TransactionCursor {
    height: u64,
    index: usize,
}

#[derive(Debug)]
struct ConfirmedTransaction {
    txid: [u8; 32],
    block_id: [u8; 32],
    kind: &'static str,
    height: u64,
    confirmations: u64,
    input_count: usize,
    output_count: usize,
    encoded_size: usize,
}

impl Explorer {
    fn new(node_address: SocketAddr) -> Result<Self, ExplorerError> {
        Ok(Self {
            client: P2pClient::new(node_address),
            randomx: RandomXEngine::new(RANDOMX_KEY)?,
        })
    }

    fn render_url(&self, url: &str) -> (u16, String) {
        let route = match parse_route(url) {
            Ok(route) => route,
            Err(error) => {
                return (
                    400,
                    page("Bad request", &format!("<p>{}</p>", escape_html(&error))),
                );
            }
        };
        let not_found = route == Route::NotFound;
        match self.render_route(route) {
            Ok(body) => (if not_found { 404 } else { 200 }, body),
            Err(ExplorerError::Invalid(message)) => (
                502,
                page(
                    "Node response error",
                    &format!("<p>{}</p>", escape_html(&message)),
                ),
            ),
            Err(error) => (
                502,
                page(
                    "Node unavailable",
                    &format!("<p>{}</p>", escape_html(&error.to_string())),
                ),
            ),
        }
    }

    fn render_route(&self, route: Route) -> Result<String, ExplorerError> {
        match route {
            Route::Home => self.render_home(),
            Route::Blocks { before } => self.render_blocks(before),
            Route::Transactions { cursor } => self.render_transactions(cursor),
            Route::Block { hash } => self.render_block(hash),
            Route::Transaction { txid } => self.render_transaction(txid),
            Route::Address {
                address,
                utxo_offset,
                history_offset,
            } => self.render_address(address, utxo_offset, history_offset),
            Route::Mempool => self.render_mempool(),
            Route::NotFound => Ok(page(
                "Not found",
                "<p>No explorer page exists for this path.</p>",
            )),
        }
    }

    fn render_home(&self) -> Result<String, ExplorerError> {
        let tip = self.tip()?;
        let mut content = String::new();
        writeln!(
            content,
            "<section class=\"card\"><h2>Node tip</h2><p>Network ID: <code>{}</code></p>",
            encode_hex(&tip.network_id)
        )
        .unwrap();
        match (tip.height, tip.block_id) {
            (Some(height), Some(block_id)) => {
                writeln!(
                    content,
                    "<p>Height: <strong>{height}</strong> · block: <a href=\"/block?hash={}\"><code>{}</code></a></p><p>Cumulative work: <code>{}</code></p></section>",
                    encode_hex(&block_id),
                    encode_hex(&block_id),
                    escape_html(&tip.cumulative_work)
                )
                .unwrap();
                let start = height.saturating_sub(9);
                content.push_str(&self.block_table(start, height, height)?);
            }
            _ => content.push_str("<p>No blocks are known by this node yet.</p></section>"),
        }
        content.push_str(
            "<p class=\"muted\">This view follows the node's current best-work chain and can change after a reorganization.</p>",
        );
        Ok(page("Explorer", &content))
    }

    fn render_blocks(&self, before: Option<u64>) -> Result<String, ExplorerError> {
        let tip = self.tip()?;
        let Some(height) = tip.height else {
            return Ok(page("Blocks", "<p>This node has no blocks yet.</p>"));
        };
        let end = before.unwrap_or(height).min(height);
        let start = end.saturating_sub(BLOCKS_PER_PAGE - 1);
        let mut content = self.block_table(start, end, height)?;
        content.push_str(&block_pagination(start, end, height));
        Ok(page("Canonical blocks", &content))
    }

    fn block_table(&self, start: u64, end: u64, tip_height: u64) -> Result<String, ExplorerError> {
        if end < start {
            return Ok("<p>No blocks in this range.</p>".into());
        }
        let mut content = String::from(
            "<section class=\"card\"><h2>Confirmed blocks</h2><table><thead><tr><th>Height</th><th>Block ID</th><th>Confirmations</th><th>Timestamp</th><th>Transactions</th></tr></thead><tbody>",
        );
        for height in (start..=end).rev() {
            let Some(block) = self.canonical_block(height)? else {
                continue;
            };
            let block_id = block.block_id(&self.randomx)?;
            let confirmations = confirmations_at_height(height, tip_height);
            writeln!(
                content,
                "<tr><td>{height}</td><td><a href=\"/block?hash={}\"><code>{}</code></a></td><td>{confirmations}</td><td>{}</td><td>{}</td></tr>",
                encode_hex(&block_id),
                encode_hex(&block_id),
                block.header.timestamp,
                block.transactions.len() + 1
            )
            .unwrap();
        }
        content.push_str("</tbody></table></section>");
        Ok(content)
    }

    fn render_transactions(
        &self,
        cursor: Option<TransactionCursor>,
    ) -> Result<String, ExplorerError> {
        let tip = self.tip()?;
        let Some(tip_height) = tip.height else {
            return Ok(page(
                "Confirmed transactions",
                "<p>This node has no confirmed transactions yet.</p>",
            ));
        };
        let initial_cursor = cursor.unwrap_or(TransactionCursor {
            height: tip_height,
            index: 0,
        });
        let mut height = initial_cursor.height.min(tip_height);
        let mut index = initial_cursor.index;
        let mut entries = Vec::with_capacity(TRANSACTIONS_PER_PAGE);
        let mut next_cursor = None;

        'blocks: while let Some(block) = self.canonical_block(height)? {
            let block_id = block.block_id(&self.randomx)?;
            let transaction_count = block.transactions.len() + 1;
            if index >= transaction_count {
                if height == 0 {
                    break;
                }
                height -= 1;
                index = 0;
                continue;
            }

            for transaction_index in index..transaction_count {
                let row = confirmed_transaction_row(
                    &block,
                    block_id,
                    height,
                    tip_height,
                    transaction_index,
                )?;
                entries.push(row);
                if entries.len() == TRANSACTIONS_PER_PAGE {
                    next_cursor = if transaction_index + 1 < transaction_count {
                        Some(TransactionCursor {
                            height,
                            index: transaction_index + 1,
                        })
                    } else if height > 0 {
                        Some(TransactionCursor {
                            height: height - 1,
                            index: 0,
                        })
                    } else {
                        None
                    };
                    break 'blocks;
                }
            }
            if height == 0 {
                break;
            }
            height -= 1;
            index = 0;
        }

        let mut content = String::from(
            "<section class=\"card\"><p class=\"muted\">Newest first. Confirmations count the transaction's own block as confirmation 1.</p><table><thead><tr><th>Transaction ID</th><th>Type</th><th>Block height</th><th>Confirmations</th><th>Inputs</th><th>Outputs</th><th>Bytes</th></tr></thead><tbody>",
        );
        for entry in &entries {
            writeln!(
                content,
                "<tr><td><a href=\"/tx?hash={}\"><code>{}</code></a></td><td>{}</td><td><a href=\"/block?hash={}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                encode_hex(&entry.txid),
                encode_hex(&entry.txid),
                entry.kind,
                encode_hex(&entry.block_id),
                entry.height,
                entry.confirmations,
                entry.input_count,
                entry.output_count,
                entry.encoded_size
            )
            .unwrap();
        }
        content.push_str("</tbody></table></section>");
        if let Some(cursor) = next_cursor {
            writeln!(
                content,
                "<nav class=\"pagination\" aria-label=\"Transaction pages\"><span></span><a class=\"page-link older\" href=\"/transactions?height={}&amp;index={}\"><span><strong>Older transactions</strong><small>Continue toward lower block heights</small></span><span aria-hidden=\"true\">→</span></a></nav>",
                cursor.height,
                cursor.index
            )
            .unwrap();
        }
        Ok(page("Confirmed transactions", &content))
    }

    fn render_block(&self, requested_id: [u8; 32]) -> Result<String, ExplorerError> {
        let block = match self.client.get_block(requested_id)? {
            P2pMessage::BlockData { block: Some(block) } => block,
            P2pMessage::BlockData { block: None } => {
                return Ok(page(
                    "Block not found",
                    "<p>The node does not know this block ID.</p>",
                ));
            }
            P2pMessage::Rejected { reason } => {
                return Err(ExplorerError::Invalid(reason));
            }
            other => return Err(unexpected_response(other)),
        };
        let actual_id = block.block_id(&self.randomx)?;
        if actual_id != requested_id {
            return Err(ExplorerError::Invalid(
                "node returned a block whose ID does not match the request".into(),
            ));
        }
        let confirmations = match self.tip()?.height {
            Some(tip_height) if block.coinbase.height <= tip_height => {
                match self.canonical_block(block.coinbase.height)? {
                    Some(canonical) if canonical.block_id(&self.randomx)? == actual_id => {
                        Some(confirmations_at_height(block.coinbase.height, tip_height))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        let coinbase_id = block.coinbase.txid()?;
        let mut content = String::new();
        writeln!(
            content,
            "<section class=\"card\"><h2>Header</h2><dl><dt>Block ID</dt><dd><code>{}</code></dd><dt>Version</dt><dd>{}</dd><dt>Height</dt><dd>{}</dd><dt>Confirmations</dt><dd>{}</dd><dt>Previous block</dt><dd><a href=\"/block?hash={}\"><code>{}</code></a></dd><dt>Merkle root</dt><dd><code>{}</code></dd><dt>Timestamp (Unix seconds)</dt><dd>{}</dd><dt>Nonce</dt><dd>{}</dd><dt>Target</dt><dd><code>{}</code></dd><dt>Encoded size</dt><dd>{} bytes</dd></dl></section>",
            encode_hex(&actual_id),
            block.header.version,
            block.coinbase.height,
            confirmation_status(confirmations),
            encode_hex(&block.header.previous_block),
            encode_hex(&block.header.previous_block),
            encode_hex(&block.header.merkle_root),
            block.header.timestamp,
            block.header.nonce,
            encode_hex(&block.header.target),
            block.encoded_size()?
        )
        .unwrap();
        content.push_str("<section class=\"card\"><h2>Coinbase</h2>");
        content.push_str(&output_table(&block.coinbase.outputs));
        writeln!(
            content,
            "<p>Coinbase transaction ID: <a href=\"/tx?hash={}\"><code>{}</code></a></p><p>Confirmations: {}</p></section>",
            encode_hex(&coinbase_id),
            encode_hex(&coinbase_id),
            confirmation_status(confirmations)
        )
        .unwrap();
        content.push_str(&transaction_id_table(&block.transactions, confirmations)?);
        Ok(page("Block", &content))
    }

    fn render_transaction(&self, txid: [u8; 32]) -> Result<String, ExplorerError> {
        let (stored, confirmations, fee) = match self.client.get_transaction(txid)? {
            P2pMessage::TransactionData {
                transaction: Some(transaction),
                confirmations,
                fee,
            } => (transaction, confirmations, fee),
            P2pMessage::TransactionData {
                transaction: None, ..
            } => {
                return Ok(page(
                    "Transaction not found",
                    "<p>The node does not know this transaction ID.</p>",
                ));
            }
            P2pMessage::Rejected { reason } => return Err(ExplorerError::Invalid(reason)),
            other => return Err(unexpected_response(other)),
        };
        let mut content = String::new();
        match stored {
            StoredTransaction::Ordinary(transaction) => {
                let actual_id = transaction.txid()?;
                if actual_id != txid {
                    return Err(ExplorerError::Invalid(
                        "node returned a transaction whose ID does not match the request".into(),
                    ));
                }
                let encoded_size = transaction.encoded_size()?;
                let serialized_size = u64::try_from(encoded_size).map_err(|_| {
                    ExplorerError::Invalid("transaction size does not fit in a u64".into())
                })?;
                let fee_details = fee.map_or_else(
                    || {
                        "<p>Fee: unavailable (peer did not provide fee data)</p><p>Fee rate: unavailable</p>".into()
                    },
                    |fee| {
                        format!(
                            "<p>Fee: {} coins ({} atomic units)</p><p>Fee rate: {}</p>",
                            format_coin_amount(fee),
                            fee,
                            format_fee_rate(fee, serialized_size)
                        )
                    },
                );
                writeln!(
                    content,
                    "<section class=\"card\"><h2>Transaction</h2><p>ID: <code>{}</code></p><p>Confirmations: {}</p><p>Encoded size: {} bytes</p>{}<h3>Inputs ({})</h3>",
                    encode_hex(&txid),
                    confirmation_status(confirmations),
                    encoded_size,
                    fee_details,
                    transaction.inputs.len()
                )
                .unwrap();
                content.push_str("<table><thead><tr><th>Previous output</th><th>Suite</th><th>Public key</th><th>Signature</th></tr></thead><tbody>");
                for input in &transaction.inputs {
                    writeln!(
                        content,
                        "<tr><td><a href=\"/tx?hash={}\"><code>{}:{} </code></a></td><td>{} ({})</td><td>{}</td><td>{}</td></tr>",
                        encode_hex(&input.previous_output.transaction_id),
                        encode_hex(&input.previous_output.transaction_id),
                        input.previous_output.output_index,
                        input.suite.wire_id(),
                        escape_html(&format!("{:?}", input.suite)),
                        bytes_details("public key", &input.public_key),
                        bytes_details("signature", &input.signature)
                    )
                    .unwrap();
                }
                content.push_str("</tbody></table><h3>Outputs</h3>");
                content.push_str(&output_table(&transaction.outputs));
                content.push_str("</section>");
            }
            StoredTransaction::Coinbase(coinbase) => {
                let actual_id = coinbase.txid()?;
                if actual_id != txid {
                    return Err(ExplorerError::Invalid(
                        "node returned a coinbase whose ID does not match the request".into(),
                    ));
                }
                writeln!(
                    content,
                    "<section class=\"card\"><h2>Coinbase</h2><p>ID: <code>{}</code></p><p>Height: {}</p><p>Confirmations: {}</p><p>Fee: not applicable (coinbase reward)</p><p>Fee rate: not applicable</p>",
                    encode_hex(&txid),
                    coinbase.height,
                    confirmation_status(confirmations)
                )
                .unwrap();
                content.push_str(&output_table(&coinbase.outputs));
                content.push_str("</section>");
            }
        }
        Ok(page("Transaction", &content))
    }

    fn render_address(
        &self,
        address: Address,
        utxo_offset: u64,
        history_offset: u64,
    ) -> Result<String, ExplorerError> {
        let tip_height = self.tip()?.height;
        let summary = match self.client.get_address_summary(address)? {
            P2pMessage::AddressSummaryData { summary } => summary,
            P2pMessage::Rejected { reason } => return Err(ExplorerError::Invalid(reason)),
            other => return Err(unexpected_response(other)),
        };
        let (utxo_total, utxos) =
            match self
                .client
                .get_address_utxos(address, utxo_offset, MAX_ADDRESS_PAGE_SIZE)?
            {
                P2pMessage::AddressUtxosData {
                    total,
                    utxos,
                    offset,
                    ..
                } if offset == utxo_offset => (total, utxos),
                P2pMessage::Rejected { reason } => return Err(ExplorerError::Invalid(reason)),
                other => return Err(unexpected_response(other)),
            };
        let (history_total, history) =
            match self
                .client
                .get_address_history(address, history_offset, MAX_ADDRESS_PAGE_SIZE)?
            {
                P2pMessage::AddressHistoryData {
                    total,
                    entries,
                    offset,
                    ..
                } if offset == history_offset => (total, entries),
                P2pMessage::Rejected { reason } => return Err(ExplorerError::Invalid(reason)),
                other => return Err(unexpected_response(other)),
            };

        let mut content = String::new();
        writeln!(
            content,
            "<section class=\"card\"><h2>Address</h2><p><code>{}</code> · {}</p><p>Confirmed balance: <strong>{}</strong></p><p>Available balance: <strong>{}</strong></p><p>Unspent outputs: {} total, {} not reserved by a mempool spend</p><p>Canonical history entries: {}</p></section>",
            escape_html(&format_address(address)),
            escape_html(&format!("{:?}", address.suite)),
            format_coin_amount(summary.confirmed_balance),
            format_coin_amount(summary.available_balance),
            summary.utxo_count,
            summary.available_utxo_count,
            summary.history_count
        )
        .unwrap();
        content.push_str("<section class=\"card\"><h2>Unspent outputs</h2>");
        if utxos.is_empty() {
            content.push_str("<p>No unspent outputs on the current best-work chain.</p>");
        } else {
            content.push_str(&utxo_table(&utxos));
        }
        content.push_str(&address_pagination(
            address,
            utxo_offset,
            utxo_total,
            history_offset,
            history_total,
        ));
        content.push_str(
            "</section><section class=\"card\"><h2>Canonical activity (newest first)</h2>",
        );
        if history.is_empty() {
            content.push_str("<p>No confirmed activity on the current best-work chain.</p>");
        } else {
            content.push_str(&activity_table(&history, tip_height));
        }
        content.push_str(&address_pagination(
            address,
            utxo_offset,
            utxo_total,
            history_offset,
            history_total,
        ));
        content.push_str("</section>");
        Ok(page("Address", &content))
    }

    fn render_mempool(&self) -> Result<String, ExplorerError> {
        let transactions = match self.client.get_mempool()? {
            P2pMessage::MempoolData { transactions } => transactions,
            P2pMessage::Rejected { reason } => return Err(ExplorerError::Invalid(reason)),
            other => return Err(unexpected_response(other)),
        };
        let mut content = String::from("<section class=\"card\"><h2>Unconfirmed transactions</h2>");
        if transactions.is_empty() {
            content.push_str("<p>The node's mempool is empty.</p>");
        } else {
            content.push_str("<p>Ordered by fee rate as supplied by this node. These transactions have zero confirmations; a zero fee is valid.</p><table><thead><tr><th>Transaction ID</th><th>Confirmations</th><th>Fee</th><th>Fee rate (atomic units/byte)</th><th>Serialized bytes</th></tr></thead><tbody>");
            for entry in transactions {
                writeln!(
                    content,
                    "<tr><td><a href=\"/tx?hash={}\"><code>{}</code></a></td><td>0</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    encode_hex(&entry.txid),
                    encode_hex(&entry.txid),
                    format_coin_amount(entry.fee),
                    format_fee_rate(entry.fee, entry.serialized_size),
                    entry.serialized_size
                )
                .unwrap();
            }
            content.push_str("</tbody></table>");
        }
        content.push_str("</section><p class=\"muted\">Mempool contents are local to the node and are lost when it restarts.</p>");
        Ok(page("Mempool", &content))
    }

    fn tip(&self) -> Result<TipData, ExplorerError> {
        match self.client.get_tip()? {
            P2pMessage::Tip {
                network_id,
                height,
                block_id,
                cumulative_work,
            } if network_id == *NETWORK_ID => Ok(TipData {
                network_id,
                height,
                block_id,
                cumulative_work,
            }),
            P2pMessage::Tip { .. } => Err(ExplorerError::Invalid(
                "node reports a different network ID".into(),
            )),
            P2pMessage::Rejected { reason } => Err(ExplorerError::Invalid(reason)),
            other => Err(unexpected_response(other)),
        }
    }

    fn canonical_block(&self, height: u64) -> Result<Option<Block>, ExplorerError> {
        match self.client.request(&P2pMessage::GetBlocks {
            start_height: height,
            count: u8::try_from(MAX_BLOCKS_PER_RESPONSE).expect("protocol maximum fits u8"),
        })? {
            P2pMessage::Blocks {
                start_height,
                mut blocks,
            } if start_height == height && blocks.len() <= MAX_BLOCKS_PER_RESPONSE => {
                Ok(if blocks.is_empty() {
                    None
                } else {
                    Some(blocks.remove(0))
                })
            }
            P2pMessage::Rejected { reason } => Err(ExplorerError::Invalid(reason)),
            other => Err(unexpected_response(other)),
        }
    }
}

struct TipData {
    network_id: [u8; 32],
    height: Option<u64>,
    block_id: Option<[u8; 32]>,
    cumulative_work: String,
}

fn parse_route(url: &str) -> Result<Route, String> {
    if url.len() > 4096 {
        return Err("request URL is too long".into());
    }
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let query = parse_query(query)?;
    let get = |key: &str| query.get(key).map(String::as_str);
    match path {
        "/" => Ok(Route::Home),
        "/blocks" => Ok(Route::Blocks {
            before: get("before")
                .map(str::parse)
                .transpose()
                .map_err(|_| "before must be a non-negative integer")?,
        }),
        "/transactions" => {
            let height = get("height");
            let index = get("index");
            let cursor = match (height, index) {
                (None, None) => None,
                (Some(height), Some(index)) => Some(TransactionCursor {
                    height: height
                        .parse()
                        .map_err(|_| "height must be a non-negative integer")?,
                    index: index
                        .parse()
                        .map_err(|_| "index must be a non-negative integer")?,
                }),
                _ => return Err("transaction pagination requires both height and index".into()),
            };
            Ok(Route::Transactions { cursor })
        }
        "/block" => Ok(Route::Block {
            hash: parse_hash(get("hash").ok_or("block page requires hash")?)?,
        }),
        "/tx" => Ok(Route::Transaction {
            txid: parse_hash(get("hash").ok_or("transaction page requires hash")?)?,
        }),
        "/address" => {
            let suite_id = get("suite")
                .ok_or("address page requires suite")?
                .parse::<u8>()
                .map_err(|_| "suite must be a numeric wire ID")?;
            let suite = SignatureSuite::from_wire_id(suite_id)
                .filter(|suite| suite.is_standardized())
                .ok_or("address suite is not accepted by consensus")?;
            Ok(Route::Address {
                address: Address {
                    suite,
                    public_key_hash: parse_hash(get("hash").ok_or("address page requires hash")?)?,
                },
                utxo_offset: parse_u64(get("utxo_offset"), 0, "utxo_offset")?,
                history_offset: parse_u64(get("history_offset"), 0, "history_offset")?,
            })
        }
        "/mempool" => Ok(Route::Mempool),
        _ => Ok(Route::NotFound),
    }
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, String> {
    let mut values = HashMap::new();
    if query.is_empty() {
        return Ok(values);
    }
    for field in query.split('&') {
        let (key, value) = field.split_once('=').unwrap_or((field, ""));
        let key = decode_component(key)?;
        let value = decode_component(value)?;
        if values.insert(key.clone(), value).is_some() {
            return Err(format!("query parameter {key:?} is duplicated"));
        }
    }
    Ok(values)
}

fn decode_component(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err("invalid percent-encoding in query".into());
                }
                let high =
                    hex_nibble(bytes[index + 1]).ok_or("invalid percent-encoding in query")?;
                let low =
                    hex_nibble(bytes[index + 2]).ok_or("invalid percent-encoding in query")?;
                decoded.push(high << 4 | low);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| "query parameter is not valid UTF-8".into())
}

fn parse_u64(value: Option<&str>, default: u64, name: &str) -> Result<u64, String> {
    value.map_or(Ok(default), |value| {
        value
            .parse()
            .map_err(|_| format!("{name} must be a non-negative integer"))
    })
}

fn parse_hash(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err("hash must contain exactly 64 hexadecimal characters".into());
    }
    let mut hash = [0; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        hash[index] = (hex_nibble(pair[0]).ok_or("hash is not hexadecimal")? << 4)
            | hex_nibble(pair[1]).ok_or("hash is not hexadecimal")?;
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

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

fn format_address(address: Address) -> String {
    format!(
        "{}:{}",
        address.suite.wire_id(),
        encode_hex(&address.public_key_hash)
    )
}

fn page(title: &str, content: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>{title}</title>
  <style>{CSS}</style>
  <script>{THEME_SCRIPT}</script>
</head>
<body>
  <div class="site-shell">
    <header class="site-header">
      <div class="brand-row">
        <a class="brand" href="/" aria-label="PQ PoW Explorer home">
          <span class="brand-mark" aria-hidden="true">PQ</span>
          <span>PQ PoW <span class="brand-subtitle">Explorer</span></span>
        </a>
        <button id="theme-toggle" class="theme-toggle" type="button" aria-label="Toggle dark mode" aria-pressed="false">
          <span aria-hidden="true">◐</span>
          <span id="theme-label">Dark mode</span>
        </button>
      </div>
      <nav class="primary-nav" aria-label="Main navigation">
        <a href="/">Overview</a>
        <a href="/blocks">Blocks</a>
        <a href="/transactions">Transactions</a>
        <a href="/mempool">Mempool</a>
      </nav>
      <div class="search-grid" aria-label="Search blockchain data">
        <form class="search-form" action="/block">
          <label for="search-block">Block ID</label>
          <div class="search-control">
            <input id="search-block" name="hash" placeholder="64-character block ID" minlength="64" maxlength="64" required>
            <button type="submit">Find block</button>
          </div>
        </form>
        <form class="search-form" action="/tx">
          <label for="search-tx">Transaction ID</label>
          <div class="search-control">
            <input id="search-tx" name="hash" placeholder="64-character transaction ID" minlength="64" maxlength="64" required>
            <button type="submit">Find transaction</button>
          </div>
        </form>
        <form class="search-form address-search" action="/address">
          <label for="search-suite">Address</label>
          <div class="search-control">
            <input id="search-suite" name="suite" type="number" min="32" max="46" placeholder="Suite" aria-label="Signature suite ID" required>
            <input name="hash" placeholder="64-character public-key hash" minlength="64" maxlength="64" aria-label="Public-key hash" required>
            <button type="submit">Find address</button>
          </div>
        </form>
      </div>
    </header>
    <main>
      <div class="page-heading"><p class="eyebrow">Proof of work · Post-quantum signatures</p><h1>{title}</h1></div>
      {content}
    </main>
    <footer class="site-footer">Read-only explorer · Data supplied by the connected node</footer>
  </div>
</body>
</html>"#,
        title = escape_html(title),
        CSS = CSS,
        THEME_SCRIPT = THEME_SCRIPT,
        content = content
    )
}

fn block_pagination(start: u64, end: u64, height: u64) -> String {
    let mut content = String::from("<nav class=\"pagination\" aria-label=\"Block pages\">");
    if end < height {
        writeln!(
            content,
            "<a class=\"page-link newer\" href=\"/blocks?before={}\"><span aria-hidden=\"true\">←</span><span><strong>Newer blocks</strong><small>Higher block heights</small></span></a>",
            end.saturating_add(BLOCKS_PER_PAGE).min(height)
        )
        .unwrap();
    } else {
        content.push_str("<span></span>");
    }
    if start > 0 {
        writeln!(
            content,
            "<a class=\"page-link older\" href=\"/blocks?before={}\"><span><strong>Older blocks</strong><small>Lower block heights</small></span><span aria-hidden=\"true\">→</span></a>",
            start - 1
        )
        .unwrap();
    } else {
        content.push_str("<span></span>");
    }
    content.push_str("</nav>");
    content
}

fn confirmations_at_height(block_height: u64, tip_height: u64) -> u64 {
    tip_height
        .checked_sub(block_height)
        .and_then(|depth| depth.checked_add(1))
        .unwrap_or(0)
}

fn confirmation_status(confirmations: Option<u64>) -> String {
    match confirmations {
        Some(count) => format!("{count} (includes its block)"),
        None => "0 (not confirmed on the current best-work chain)".into(),
    }
}

fn format_fee_rate(fee: u128, serialized_size: u64) -> String {
    if serialized_size == 0 {
        return "unavailable".into();
    }

    let size = u128::from(serialized_size);
    let whole = fee / size;
    let remainder = fee % size;
    if remainder == 0 {
        return format!("{whole} atomic units/byte ({fee}/{serialized_size} exact)");
    }
    let fractional = remainder * 1_000_000_000 / size;
    format!("~{whole}.{fractional:09} atomic units/byte ({fee}/{serialized_size} exact)")
}

fn confirmed_transaction_row(
    block: &Block,
    block_id: [u8; 32],
    height: u64,
    tip_height: u64,
    index: usize,
) -> Result<ConfirmedTransaction, ExplorerError> {
    let confirmations = confirmations_at_height(height, tip_height);
    if index == 0 {
        Ok(ConfirmedTransaction {
            txid: block.coinbase.txid()?,
            block_id,
            kind: "coinbase",
            height,
            confirmations,
            input_count: 0,
            output_count: block.coinbase.outputs.len(),
            encoded_size: block.coinbase.encode()?.len(),
        })
    } else {
        let transaction = block
            .transactions
            .get(index - 1)
            .ok_or_else(|| ExplorerError::Invalid("block transaction index is invalid".into()))?;
        Ok(ConfirmedTransaction {
            txid: transaction.txid()?,
            block_id,
            kind: "ordinary",
            height,
            confirmations,
            input_count: transaction.inputs.len(),
            output_count: transaction.outputs.len(),
            encoded_size: transaction.encoded_size()?,
        })
    }
}

const CSS: &str = r#"
:root {
  color-scheme: light;
  --page: #f3f6fb;
  --surface: #ffffff;
  --surface-raised: #f8faff;
  --text: #182230;
  --muted: #64748b;
  --border: #dce4ef;
  --accent: #2459c4;
  --accent-hover: #1948a6;
  --accent-soft: #e9f0ff;
  --code: #eef2f8;
  --table-head: #f1f5fb;
  --shadow: 0 12px 32px rgb(22 42 74 / 7%);
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --page: #0c111b;
  --surface: #151d2b;
  --surface-raised: #1b2637;
  --text: #e7edf7;
  --muted: #a0aec2;
  --border: #2b3a50;
  --accent: #91b6ff;
  --accent-hover: #b6ceff;
  --accent-soft: #223553;
  --code: #202c3f;
  --table-head: #1c293b;
  --shadow: 0 12px 32px rgb(0 0 0 / 24%);
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme]) {
    color-scheme: dark;
    --page: #0c111b;
    --surface: #151d2b;
    --surface-raised: #1b2637;
    --text: #e7edf7;
    --muted: #a0aec2;
    --border: #2b3a50;
    --accent: #91b6ff;
    --accent-hover: #b6ceff;
    --accent-soft: #223553;
    --code: #202c3f;
    --table-head: #1c293b;
    --shadow: 0 12px 32px rgb(0 0 0 / 24%);
  }
}
* { box-sizing: border-box; }
html { min-width: 320px; scroll-behavior: smooth; }
body {
  min-height: 100vh;
  margin: 0;
  background:
    radial-gradient(ellipse at 12% 0%, var(--accent-soft), transparent 34rem),
    var(--page);
  color: var(--text);
  font: 15px/1.6 Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
a { color: var(--accent); text-decoration: none; }
a:hover { color: var(--accent-hover); text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible {
  outline: 3px solid var(--accent);
  outline-offset: 3px;
}
.site-shell { width: min(1240px, calc(100% - 40px)); margin: 0 auto; }
.site-header {
  margin: 22px 0 34px;
  padding: 22px 26px 20px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 18px;
  box-shadow: var(--shadow);
}
.brand-row, .primary-nav, .search-control, .pagination, .page-link {
  display: flex;
  align-items: center;
}
.brand-row { justify-content: space-between; gap: 18px; }
.brand {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  color: var(--text);
  font-size: 19px;
  font-weight: 750;
  letter-spacing: -.03em;
}
.brand:hover { color: var(--text); text-decoration: none; }
.brand-mark {
  display: grid;
  width: 42px;
  height: 42px;
  place-items: center;
  border-radius: 13px;
  background: linear-gradient(145deg, #326ce0, #1d4297);
  color: #fff;
  font-size: 14px;
  letter-spacing: .04em;
}
.brand-subtitle { color: var(--muted); font-weight: 550; }
.theme-toggle, button {
  min-height: 40px;
  padding: 9px 13px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface-raised);
  color: var(--text);
  font: inherit;
  font-weight: 650;
  cursor: pointer;
  transition: background .15s ease, border-color .15s ease, transform .15s ease;
}
.theme-toggle { display: inline-flex; align-items: center; gap: 9px; }
.theme-toggle:hover { border-color: var(--accent); background: var(--accent-soft); }
button[type="submit"] {
  border-color: var(--accent);
  background: var(--accent);
  color: #fff;
  white-space: nowrap;
}
button[type="submit"]:hover { border-color: var(--accent-hover); background: var(--accent-hover); }
.primary-nav { gap: 8px; margin: 18px 0; padding: 5px 0 14px; border-bottom: 1px solid var(--border); }
.primary-nav a { padding: 7px 12px; border-radius: 8px; color: var(--muted); font-weight: 650; }
.primary-nav a:hover { background: var(--accent-soft); color: var(--accent); text-decoration: none; }
.search-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
.search-form { min-width: 0; padding: 12px; border: 1px solid var(--border); border-radius: 12px; background: var(--surface-raised); }
.search-form label { display: block; margin-bottom: 7px; color: var(--muted); font-size: 12px; font-weight: 750; letter-spacing: .07em; text-transform: uppercase; }
.search-control { gap: 8px; }
.search-control input { min-width: 0; width: 100%; }
.address-search .search-control { flex-wrap: wrap; }
.address-search input[name="suite"] { flex: 0 0 76px; }
input {
  min-height: 40px;
  padding: 8px 10px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
  color: var(--text);
  font: inherit;
}
input::placeholder { color: var(--muted); opacity: .8; }
main { min-height: 40vh; }
.page-heading { margin: 0 0 22px; }
.page-heading h1 { margin: 0; font-size: clamp(26px, 4vw, 36px); line-height: 1.2; letter-spacing: -.04em; }
.eyebrow { margin: 0 0 7px; color: var(--muted); font-size: 11px; font-weight: 800; letter-spacing: .13em; text-transform: uppercase; }
section.card {
  margin: 18px 0;
  padding: 22px;
  overflow: hidden;
  border: 1px solid var(--border);
  border-radius: 15px;
  background: var(--surface);
  box-shadow: var(--shadow);
}
section.card h2 { margin: 0 0 15px; font-size: 19px; letter-spacing: -.02em; }
section.card h3 { margin: 20px 0 9px; font-size: 15px; }
section.card > :last-child { margin-bottom: 0; }
.muted, .site-footer { color: var(--muted); }
.site-footer { padding: 22px 0 32px; text-align: center; font-size: 13px; }
table { display: block; width: 100%; overflow-x: auto; border-collapse: collapse; font-size: 13px; }
thead { background: var(--table-head); }
th, td { padding: 11px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
th { color: var(--muted); font-size: 11px; font-weight: 800; letter-spacing: .06em; text-transform: uppercase; white-space: nowrap; }
tbody tr:hover { background: var(--surface-raised); }
td code, dd code, p code { overflow-wrap: anywhere; }
code { padding: 2px 5px; border-radius: 5px; background: var(--code); color: var(--text); font: .9em ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
dt { margin-top: 12px; color: var(--muted); font-size: 12px; font-weight: 750; }
dd { margin: 3px 0 0; overflow-wrap: anywhere; }
details { margin: 8px 0; }
summary { color: var(--accent); cursor: pointer; font-weight: 650; }
.pagination { justify-content: space-between; gap: 16px; margin: 18px 0 8px; }
.page-link {
  min-width: min(240px, 48%);
  justify-content: space-between;
  gap: 18px;
  padding: 12px 15px;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--surface);
}
.page-link:hover { border-color: var(--accent); background: var(--accent-soft); text-decoration: none; }
.page-link strong, .page-link small { display: block; }
.page-link small { color: var(--muted); font-size: 11px; }
.pagination > span { flex: 1; }
@media (max-width: 900px) {
  .search-grid { grid-template-columns: 1fr; }
}
@media (max-width: 600px) {
  .site-shell { width: min(100% - 22px, 1240px); }
  .site-header { margin: 11px 0 24px; padding: 16px; border-radius: 14px; }
  .brand { font-size: 16px; }
  .brand-mark { width: 36px; height: 36px; }
  .primary-nav { gap: 2px; }
  .primary-nav a { padding: 7px 9px; font-size: 13px; }
  .search-control { align-items: stretch; flex-wrap: wrap; }
  .search-control input { flex: 1 1 100%; }
  .address-search input[name="suite"] { flex: 0 0 78px; }
  .address-search input[name="hash"] { flex: 1 1 160px; }
  section.card { padding: 16px; border-radius: 12px; }
  .pagination { align-items: stretch; }
  .page-link { min-width: 0; flex: 1; gap: 8px; padding: 10px; }
  .page-link small { display: none; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; }
}
"#;

const THEME_SCRIPT: &str = r#"
(() => {
  const storageKey = "pq-pow-explorer-theme";
  let storedTheme = null;
  try {
    storedTheme = window.localStorage.getItem(storageKey);
  } catch (error) {
    console.warn("Could not read the saved explorer theme preference", error);
  }
  const initialTheme = storedTheme === "light" || storedTheme === "dark"
    ? storedTheme
    : (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  document.documentElement.dataset.theme = initialTheme;
  window.addEventListener("DOMContentLoaded", () => {
    const button = document.getElementById("theme-toggle");
    const label = document.getElementById("theme-label");
    const applyTheme = (theme) => {
      document.documentElement.dataset.theme = theme;
      const dark = theme === "dark";
      button.setAttribute("aria-pressed", String(dark));
      button.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
      label.textContent = dark ? "Light mode" : "Dark mode";
    };
    applyTheme(initialTheme);
    button.addEventListener("click", () => {
      const nextTheme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      applyTheme(nextTheme);
      try {
        window.localStorage.setItem(storageKey, nextTheme);
      } catch (error) {
        console.warn("Could not save the explorer theme preference", error);
      }
    });
  });
})();
"#;

fn output_table(outputs: &[pq_pow_blockchain::TxOutput]) -> String {
    let mut content = String::from(
        "<table><thead><tr><th>Index</th><th>Address</th><th>Amount</th></tr></thead><tbody>",
    );
    for (index, output) in outputs.iter().enumerate() {
        let address = format_address(output.address);
        writeln!(
            content,
            "<tr><td>{index}</td><td><a href=\"/address?suite={}&amp;hash={}\"><code>{}</code></a></td><td>{}</td></tr>",
            output.address.suite.wire_id(),
            encode_hex(&output.address.public_key_hash),
            escape_html(&address),
            format_coin_amount(output.amount)
        )
        .unwrap();
    }
    content.push_str("</tbody></table>");
    content
}

fn transaction_id_table(
    transactions: &[Transaction],
    confirmations: Option<u64>,
) -> Result<String, ExplorerError> {
    let mut content = String::from(
        "<section class=\"card\"><h2>Transactions</h2><table><thead><tr><th>Index</th><th>Transaction ID</th><th>Confirmations</th><th>Inputs</th><th>Outputs</th><th>Bytes</th></tr></thead><tbody>",
    );
    for (index, transaction) in transactions.iter().enumerate() {
        let txid = transaction.txid()?;
        writeln!(
            content,
            "<tr><td>{}</td><td><a href=\"/tx?hash={}\"><code>{}</code></a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            index + 1,
            encode_hex(&txid),
            encode_hex(&txid),
            confirmations.unwrap_or(0),
            transaction.inputs.len(),
            transaction.outputs.len(),
            transaction.encoded_size()?
        )
        .unwrap();
    }
    content.push_str("</tbody></table></section>");
    Ok(content)
}

fn bytes_details(label: &str, bytes: &[u8]) -> String {
    format!(
        "<details><summary>{label}: {} bytes</summary><code>{}</code></details>",
        bytes.len(),
        encode_hex(bytes)
    )
}

fn utxo_table(utxos: &[AddressUtxo]) -> String {
    let mut content = String::from(
        "<table><thead><tr><th>Outpoint</th><th>Amount</th><th>Created</th><th>Type</th><th>Mempool status</th></tr></thead><tbody>",
    );
    for utxo in utxos {
        writeln!(
            content,
            "<tr><td><a href=\"/tx?hash={}\"><code>{}:{} </code></a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            encode_hex(&utxo.outpoint.transaction_id),
            encode_hex(&utxo.outpoint.transaction_id),
            utxo.outpoint.output_index,
            format_coin_amount(utxo.output.amount),
            utxo.created_height,
            if utxo.coinbase { "coinbase" } else { "ordinary" },
            if utxo.reserved_by_mempool {
                "reserved by a pending spend"
            } else {
                "available"
            }
        )
        .unwrap();
    }
    content.push_str("</tbody></table>");
    content
}

fn activity_table(entries: &[AddressActivity], tip_height: Option<u64>) -> String {
    let mut content = String::from(
        "<table><thead><tr><th>Height</th><th>Transaction ID</th><th>Confirmations</th><th>Type</th><th>Received</th><th>Spent</th></tr></thead><tbody>",
    );
    for activity in entries {
        let confirmations = tip_height
            .map(|tip| confirmations_at_height(activity.height, tip))
            .unwrap_or(0);
        writeln!(
            content,
            "<tr><td>{}</td><td><a href=\"/tx?hash={}\"><code>{}</code></a></td><td>{confirmations}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            activity.height,
            encode_hex(&activity.txid),
            encode_hex(&activity.txid),
            if activity.coinbase { "coinbase" } else { "ordinary" },
            format_coin_amount(activity.received),
            format_coin_amount(activity.spent)
        )
        .unwrap();
    }
    content.push_str("</tbody></table>");
    content
}

fn address_pagination(
    address: Address,
    utxo_offset: u64,
    utxo_total: u64,
    history_offset: u64,
    history_total: u64,
) -> String {
    let base = format!(
        "/address?suite={}&hash={}",
        address.suite.wire_id(),
        encode_hex(&address.public_key_hash)
    );
    let page_size = u64::from(pq_pow_blockchain::MAX_ADDRESS_PAGE_SIZE);
    let mut content = String::from("<nav class=\"pagination\">");
    if utxo_offset > 0 {
        write!(
            content,
            "<a href=\"{base}&amp;utxo_offset={}&amp;history_offset={history_offset}\">Previous UTXOs</a>",
            utxo_offset.saturating_sub(page_size)
        )
        .unwrap();
    }
    if utxo_offset.saturating_add(page_size) < utxo_total {
        write!(
            content,
            "<a href=\"{base}&amp;utxo_offset={}&amp;history_offset={history_offset}\">Next UTXOs</a>",
            utxo_offset.saturating_add(page_size)
        )
        .unwrap();
    }
    if history_offset > 0 {
        write!(
            content,
            "<a href=\"{base}&amp;utxo_offset={utxo_offset}&amp;history_offset={}\">Previous history</a>",
            history_offset.saturating_sub(page_size)
        )
        .unwrap();
    }
    if history_offset.saturating_add(page_size) < history_total {
        write!(
            content,
            "<a href=\"{base}&amp;utxo_offset={utxo_offset}&amp;history_offset={}\">Next history</a>",
            history_offset.saturating_add(page_size)
        )
        .unwrap();
    }
    content.push_str("</nav>");
    content
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn unexpected_response(response: P2pMessage) -> ExplorerError {
    ExplorerError::Invalid(format!("unexpected response from node: {response:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_pow_blockchain::{CoinbaseTransaction, TxOutput};
    use std::{net::TcpListener, thread};

    #[test]
    fn explorer_routes_parse_hashes_and_pagination_safely() {
        assert_eq!(
            parse_route("/blocks").unwrap(),
            Route::Blocks { before: None }
        );
        assert_eq!(
            parse_route("/blocks?before=40").unwrap(),
            Route::Blocks { before: Some(40) }
        );
        assert_eq!(
            parse_route("/transactions?height=40&index=3").unwrap(),
            Route::Transactions {
                cursor: Some(TransactionCursor {
                    height: 40,
                    index: 3
                })
            }
        );
        assert_eq!(
            parse_route(
                "/address?suite=32&hash=0000000000000000000000000000000000000000000000000000000000000000&history_offset=10"
            )
            .unwrap(),
            Route::Address {
                address: Address {
                    suite: SignatureSuite::MlDsa44,
                    public_key_hash: [0; 32],
                },
                utxo_offset: 0,
                history_offset: 10,
            }
        );
        assert!(parse_route("/tx?hash=bad").is_err());
        assert!(parse_route("/blocks?before=-1").is_err());
        assert!(parse_route("/blocks?before=1&before=2").is_err());
        assert!(parse_route("/transactions?height=4").is_err());
        assert!(parse_route("/transactions?height=4&index=-1").is_err());
        assert!(parse_route("/address?suite=1&hash=0000000000000000000000000000000000000000000000000000000000000000").is_err());
    }

    #[test]
    fn block_pagination_labels_follow_height_order() {
        let links = block_pagination(20, 39, 99);
        assert!(links.contains("Newer blocks</strong><small>Higher block heights"));
        assert!(links.contains("href=\"/blocks?before=59\""));
        assert!(links.contains("Older blocks</strong><small>Lower block heights"));
        assert!(links.contains("href=\"/blocks?before=19\""));

        let first_page = block_pagination(0, 19, 99);
        assert!(first_page.contains("Newer blocks"));
        assert!(!first_page.contains("Older blocks"));

        let latest_page = block_pagination(80, 99, 99);
        assert!(!latest_page.contains("Newer blocks"));
        assert!(latest_page.contains("Older blocks"));
    }

    #[test]
    fn confirmation_count_includes_the_transaction_block() {
        assert_eq!(confirmations_at_height(0, 0), 1);
        assert_eq!(confirmations_at_height(4, 8), 5);
        assert_eq!(confirmations_at_height(9, 8), 0);
    }

    #[test]
    fn confirmed_transaction_rows_include_coinbase_and_its_confirmation() {
        let block = Block::new(
            [0; 32],
            4,
            10,
            [0xff; 32],
            0,
            pq_pow_blockchain::CoinbaseTransaction {
                height: 4,
                outputs: vec![pq_pow_blockchain::TxOutput {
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
        let row = confirmed_transaction_row(&block, [2; 32], 4, 8, 0).unwrap();
        assert_eq!(row.txid, block.coinbase.txid().unwrap());
        assert_eq!(row.block_id, [2; 32]);
        assert_eq!(row.kind, "coinbase");
        assert_eq!(row.confirmations, 5);
        assert_eq!(row.input_count, 0);
        assert_eq!(row.output_count, 1);
    }

    #[test]
    fn block_and_confirmed_transaction_pages_are_newest_first() {
        let randomx = RandomXEngine::new(RANDOMX_KEY).unwrap();
        let block0 = Block::new(
            [0; 32],
            0,
            100,
            [0xff; 32],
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
        let block0_id = block0.block_id(&randomx).unwrap();
        let block1 = Block::new(
            block0_id,
            1,
            101,
            [0xff; 32],
            0,
            CoinbaseTransaction {
                height: 1,
                outputs: vec![TxOutput {
                    address: Address {
                        suite: SignatureSuite::MlDsa44,
                        public_key_hash: [2; 32],
                    },
                    amount: 1,
                }],
            },
            vec![],
        )
        .unwrap();
        let block1_id = block1.block_id(&randomx).unwrap();
        let coinbase0_id = block0.coinbase.txid().unwrap();
        let coinbase1_id = block1.coinbase.txid().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            for expected_height in [None, Some(1), Some(0), None, Some(1), Some(0)] {
                let (mut stream, _) = listener.accept().unwrap();
                let request = pq_pow_blockchain::p2p::read_message(&mut stream).unwrap();
                let response = match (expected_height, request) {
                    (None, P2pMessage::GetTip) => P2pMessage::Tip {
                        network_id: *NETWORK_ID,
                        height: Some(1),
                        block_id: Some(block1_id),
                        cumulative_work: "2".into(),
                    },
                    (
                        Some(height),
                        P2pMessage::GetBlocks {
                            start_height,
                            count: 1,
                        },
                    ) if start_height == height => P2pMessage::Blocks {
                        start_height: height,
                        blocks: vec![if height == 0 {
                            block0.clone()
                        } else {
                            block1.clone()
                        }],
                    },
                    (expected, actual) => {
                        panic!("expected query at {expected:?}, received {actual:?}")
                    }
                };
                pq_pow_blockchain::p2p::write_message(&mut stream, &response).unwrap();
            }
        });

        let explorer = Explorer {
            client: P2pClient::new(address),
            randomx,
        };
        let (status, blocks) = explorer.render_url("/blocks");
        assert_eq!(status, 200);
        assert!(
            blocks.find(&encode_hex(&block1_id)).unwrap()
                < blocks.find(&encode_hex(&block0_id)).unwrap()
        );
        assert!(blocks.contains("<td>1</td>"));
        assert!(blocks.contains("<td>2</td>"));

        let (status, transactions) = explorer.render_url("/transactions");
        assert_eq!(status, 200);
        assert!(
            transactions.find(&encode_hex(&coinbase1_id)).unwrap()
                < transactions.find(&encode_hex(&coinbase0_id)).unwrap()
        );
        assert!(transactions.contains("<td>coinbase</td>"));
        assert!(transactions.contains("<td>1</td><td>0</td><td>1</td>"));
        assert!(transactions.contains("<td>2</td><td>0</td><td>1</td>"));
        peer.join().unwrap();
    }

    #[test]
    fn explorer_escapes_untrusted_html_and_decodes_query_components() {
        assert_eq!(
            escape_html("<tag a=\"'&\">"),
            "&lt;tag a=&quot;&#39;&amp;&quot;&gt;"
        );
        assert_eq!(decode_component("a%26b+c").unwrap(), "a&b c");
        assert!(decode_component("%xz").is_err());
    }

    #[test]
    fn explorer_pages_include_accessible_persistent_theme_toggle() {
        let rendered = page("Overview", "<p>Node summary</p>");
        assert!(rendered.contains("id=\"theme-toggle\""));
        assert!(rendered.contains("aria-pressed=\"false\""));
        assert!(rendered.contains("pq-pow-explorer-theme"));
        assert!(rendered.contains(":root[data-theme=\"dark\"]"));
        assert!(rendered.contains("<main>"));
    }

    #[test]
    fn transaction_detail_displays_fee_and_fee_rate() {
        let transaction = Transaction {
            inputs: vec![],
            outputs: vec![],
        };
        let txid = transaction.txid().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(matches!(
                pq_pow_blockchain::p2p::read_message(&mut stream).unwrap(),
                P2pMessage::GetTransaction { txid: requested } if requested == txid
            ));
            pq_pow_blockchain::p2p::write_message(
                &mut stream,
                &P2pMessage::TransactionData {
                    transaction: Some(StoredTransaction::Ordinary(transaction)),
                    confirmations: Some(2),
                    fee: Some(3),
                },
            )
            .unwrap();
        });

        let explorer = Explorer::new(address).unwrap();
        let (status, rendered) = explorer.render_url(&format!("/tx?hash={}", encode_hex(&txid)));
        assert_eq!(status, 200);
        assert!(rendered.contains("Fee: 0.000000000000000003 coins (3 atomic units)"));
        assert!(rendered.contains("~0.250000000 atomic units/byte (3/12 exact)"));
        peer.join().unwrap();
    }

    #[test]
    fn unknown_explorer_routes_return_not_found() {
        let explorer = Explorer::new("127.0.0.1:0".parse().unwrap()).unwrap();
        let (status, body) = explorer.render_url("/missing");
        assert_eq!(status, 404);
        assert!(body.contains("No explorer page exists"));
    }

    #[test]
    fn transaction_detail_helpers_escape_untrusted_hex_context() {
        let rendered = bytes_details("signature", b"</code><script>");
        assert!(rendered.contains("3c2f636f64653e3c7363726970743e"));
        assert!(!rendered.contains("</code><script>"));
    }
}
