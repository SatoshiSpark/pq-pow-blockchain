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
        start: u64,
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
            Route::Blocks { start } => self.render_blocks(start),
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
                content.push_str(&self.block_table(start, height)?);
            }
            _ => content.push_str("<p>No blocks are known by this node yet.</p></section>"),
        }
        content.push_str(
            "<p class=\"muted\">This view follows the node's current best-work chain and can change after a reorganization.</p>",
        );
        Ok(page("Explorer", &content))
    }

    fn render_blocks(&self, start: u64) -> Result<String, ExplorerError> {
        let tip = self.tip()?;
        let Some(height) = tip.height else {
            return Ok(page("Blocks", "<p>This node has no blocks yet.</p>"));
        };
        let end = start.saturating_add(BLOCKS_PER_PAGE - 1).min(height);
        let mut content = self.block_table(start, end)?;
        content.push_str("<nav class=\"pagination\">");
        if start > 0 {
            writeln!(
                content,
                "<a href=\"/blocks?start={}\">← Newer blocks</a>",
                start.saturating_sub(BLOCKS_PER_PAGE)
            )
            .unwrap();
        }
        if end < height {
            writeln!(
                content,
                "<a href=\"/blocks?start={}\">Older blocks →</a>",
                end.saturating_add(1)
            )
            .unwrap();
        }
        content.push_str("</nav>");
        Ok(page("Canonical blocks", &content))
    }

    fn block_table(&self, start: u64, end: u64) -> Result<String, ExplorerError> {
        if end < start {
            return Ok("<p>No blocks in this range.</p>".into());
        }
        let mut content = String::from(
            "<section class=\"card\"><h2>Canonical blocks</h2><table><thead><tr><th>Height</th><th>Block ID</th><th>Timestamp</th><th>Transactions</th></tr></thead><tbody>",
        );
        for height in start..=end {
            let Some(block) = self.canonical_block(height)? else {
                continue;
            };
            let block_id = block.block_id(&self.randomx)?;
            writeln!(
                content,
                "<tr><td>{height}</td><td><a href=\"/block?hash={}\"><code>{}</code></a></td><td>{}</td><td>{}</td></tr>",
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
        let coinbase_id = block.coinbase.txid()?;
        let mut content = String::new();
        writeln!(
            content,
            "<section class=\"card\"><h2>Header</h2><dl><dt>Block ID</dt><dd><code>{}</code></dd><dt>Version</dt><dd>{}</dd><dt>Height</dt><dd>{}</dd><dt>Previous block</dt><dd><a href=\"/block?hash={}\"><code>{}</code></a></dd><dt>Merkle root</dt><dd><code>{}</code></dd><dt>Timestamp (Unix seconds)</dt><dd>{}</dd><dt>Nonce</dt><dd>{}</dd><dt>Target</dt><dd><code>{}</code></dd><dt>Encoded size</dt><dd>{} bytes</dd></dl></section>",
            encode_hex(&actual_id),
            block.header.version,
            block.coinbase.height,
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
            "<p>Coinbase transaction ID: <a href=\"/tx?hash={}\"><code>{}</code></a></p></section>",
            encode_hex(&coinbase_id),
            encode_hex(&coinbase_id)
        )
        .unwrap();
        content.push_str(&transaction_id_table(&block.transactions)?);
        Ok(page("Block", &content))
    }

    fn render_transaction(&self, txid: [u8; 32]) -> Result<String, ExplorerError> {
        let stored = match self.client.get_transaction(txid)? {
            P2pMessage::TransactionData {
                transaction: Some(transaction),
            } => transaction,
            P2pMessage::TransactionData { transaction: None } => {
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
                writeln!(
                    content,
                    "<section class=\"card\"><h2>Transaction</h2><p>ID: <code>{}</code></p><p>Encoded size: {} bytes</p><h3>Inputs ({})</h3>",
                    encode_hex(&txid),
                    transaction.encoded_size()?,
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
                    "<section class=\"card\"><h2>Coinbase</h2><p>ID: <code>{}</code></p><p>Height: {}</p>",
                    encode_hex(&txid),
                    coinbase.height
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
            content.push_str(&activity_table(&history));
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
            content.push_str("<p>Ordered by fee rate as supplied by this node. A zero fee is valid.</p><table><thead><tr><th>Transaction ID</th><th>Fee</th><th>Fee rate (atomic units/byte)</th><th>Serialized bytes</th></tr></thead><tbody>");
            for entry in transactions {
                writeln!(
                    content,
                    "<tr><td><a href=\"/tx?hash={}\"><code>{}</code></a></td><td>{}</td><td>{}/{}</td><td>{}</td></tr>",
                    encode_hex(&entry.txid),
                    encode_hex(&entry.txid),
                    format_coin_amount(entry.fee),
                    entry.fee,
                    entry.serialized_size,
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
            start: parse_u64(get("start"), 0, "start")?,
        }),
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
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><style>{}</style></head><body><header><h1><a href=\"/\">PQ PoW Explorer</a></h1><nav><a href=\"/\">Overview</a> · <a href=\"/blocks?start=0\">Blocks</a> · <a href=\"/mempool\">Mempool</a></nav><form action=\"/block\"><label>Block ID <input name=\"hash\" minlength=\"64\" maxlength=\"64\"></label><button>Search</button></form><form action=\"/tx\"><label>Transaction ID <input name=\"hash\" minlength=\"64\" maxlength=\"64\"></label><button>Search</button></form><form action=\"/address\"><label>Suite ID <input name=\"suite\" type=\"number\" min=\"32\" max=\"46\"></label><label>Public-key hash <input name=\"hash\" minlength=\"64\" maxlength=\"64\"></label><button>Address</button></form></header><main><h1>{}</h1>{}</main></body></html>",
        escape_html(title),
        CSS,
        escape_html(title),
        content
    )
}

const CSS: &str = "body{font:16px system-ui,sans-serif;line-height:1.5;margin:0 auto;padding:1rem;max-width:1100px;color:#20242a;background:#f5f7fa}header,section.card{background:#fff;border:1px solid #d6dbe1;border-radius:8px;padding:1rem;margin:1rem 0}header h1{margin-top:0}nav{margin:.5rem 0}form{display:inline-flex;gap:.5rem;align-items:center;margin:.3rem .6rem .3rem 0;flex-wrap:wrap}input{max-width:28rem}table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}th,td{text-align:left;vertical-align:top;padding:.5rem;border-bottom:1px solid #e1e4e8}code{overflow-wrap:anywhere}dt{font-weight:bold;margin-top:.4rem}dd{margin-left:0;overflow-wrap:anywhere}.muted{color:#5d6670}.pagination{display:flex;justify-content:space-between}";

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

fn transaction_id_table(transactions: &[Transaction]) -> Result<String, ExplorerError> {
    let mut content = String::from(
        "<section class=\"card\"><h2>Transactions</h2><table><thead><tr><th>Index</th><th>Transaction ID</th><th>Inputs</th><th>Outputs</th><th>Bytes</th></tr></thead><tbody>",
    );
    for (index, transaction) in transactions.iter().enumerate() {
        let txid = transaction.txid()?;
        writeln!(
            content,
            "<tr><td>{}</td><td><a href=\"/tx?hash={}\"><code>{}</code></a></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            index + 1,
            encode_hex(&txid),
            encode_hex(&txid),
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

fn activity_table(entries: &[AddressActivity]) -> String {
    let mut content = String::from(
        "<table><thead><tr><th>Height</th><th>Transaction ID</th><th>Type</th><th>Received</th><th>Spent</th></tr></thead><tbody>",
    );
    for activity in entries {
        writeln!(
            content,
            "<tr><td>{}</td><td><a href=\"/tx?hash={}\"><code>{}</code></a></td><td>{}</td><td>{}</td><td>{}</td></tr>",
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

    #[test]
    fn explorer_routes_parse_hashes_and_pagination_safely() {
        assert_eq!(
            parse_route("/blocks?start=40").unwrap(),
            Route::Blocks { start: 40 }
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
        assert!(parse_route("/blocks?start=-1").is_err());
        assert!(parse_route("/blocks?start=1&start=2").is_err());
        assert!(parse_route("/address?suite=1&hash=0000000000000000000000000000000000000000000000000000000000000000").is_err());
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
