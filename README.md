# PQ PoW Blockchain

A Rust prototype of a proof-of-work UTXO blockchain with RandomX mining and
payments to post-quantum public-key hashes. The repository includes a validating
node, a solo-miner binary, persistent block files, and a small TCP peer
protocol.

> **Status:** experimental public-testnet software. It is not audited and is
> not suitable for real funds. See [Before using this beyond development](#before-using-this-beyond-development).

**Jump to:** [Build and test](#build-and-test) · [Node and miner usage](#usage-node-and-miner) · [Consensus](#consensus-and-transaction-details) · [Peer protocol](#data-and-peer-protocol-reference) · [Current gaps](#before-using-this-beyond-development)

## What the defaults mean

| Area | Current behavior |
| --- | --- |
| Currency | 18 decimal places; amounts are integer `u128` atomic units. One coin is `10^18` units. |
| Block reward | Fixed subsidy of 1 coin plus all fees in the block. The coinbase must claim exactly that sum. |
| Proof of work | RandomX; the prototype uses a fixed seed key and an intentionally easy initial target. |
| Difficulty | Retarget every 10 blocks toward 60 seconds per block; measured time is clamped to ¼×–4× the expected span. |
| Block size | 4 MiB maximum encoded block; 1 MiB maximum encoded ordinary transaction. Oversize blocks are rejected, not reward-penalized. |
| Payments | Scriptless outputs to a suite-tagged, domain-separated BLAKE3 hash of a public key. Consensus accepts standardized ML-DSA and SLH-DSA suites only. |
| Fork choice | A branch replaces the current choice only when it has strictly more cumulative work. Equal work preserves the branch the node selected first. |
| Genesis | No hard-coded genesis checkpoint or privileged first block. Independently rooted valid chains compete by cumulative work. |

These are the executable defaults, not a finished production-network
specification. The node binary uses them directly; an embedded application can
pass custom `ConsensusParams`, but its peers must use compatible rules. The
sections below explain how to run the binaries, what their interfaces expose,
and what they do not provide.

## Build and test

Build from the repository root. RandomX and the PQ-cryptography libraries build
native code, so you need:

- A Rust toolchain.
- A C and C++ toolchain.
- CMake and GNU Make.

Common checks:

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
```

## Usage: node and miner

### 1. Start a node

The node executable takes positional arguments after the `--node` marker:

```text
cargo run [--release] -- --node [DATA_DIR] [BIND_ADDR] [PEER_HOST:PORT ...]
```

For example, start a local node with an empty archive:

```sh
cargo run --release -- --node ./pq-pow-data 127.0.0.1:18444
```

The process stays in the foreground and listens until stopped. At startup it
prints its selected tip and mempool count; it does not provide an interactive
console or a live status dashboard.

| Argument | Meaning | Default |
| --- | --- | --- |
| `--node` | Required marker that selects node mode. | None |
| `DATA_DIR` | Directory for the node's block archive. | `pq-pow-data` |
| `BIND_ADDR` | Numeric IP-and-port address to listen on. | `127.0.0.1:18444` |
| `PEER_HOST:PORT` | Optional peer seed; repeat for more peers. Hostnames are resolved at startup. | None |

The node's archive is written under `DATA_DIR/blocks`. The `blocks` directory
contains one JSON file per accepted block, including valid side branches, plus
an arrival-order file used to preserve equal-work fork preference. On restart,
the node reloads and revalidates the archived blocks before serving requests.
The mempool is **not** persisted.

If you run the node binary without `--node`, it prints the usage line and
defaults. For example:

```sh
cargo run -- --help
```

### 2. Connect local nodes

Use a different data directory and bind port for each node. Start the first
node as above, then start a second one in another terminal:

```sh
cargo run --release -- --node ./pq-pow-data-b 127.0.0.1:18445 127.0.0.1:18444
```

The second node connects to the first, asks it for peer candidates, and tries to
synchronize before it begins listening. Because this example is on one
computer, `127.0.0.1` is appropriate. For a reachable network node, bind to an
interface that accepts the desired connections (for example
`0.0.0.0:18444`) and allow the port through your firewall. The peer protocol
does not authenticate peers.

Peer seeds may be socket addresses or hostnames with ports, such as
`node.example.net:18444`. A seed hostname is resolved by the node binary;
the bind address itself must be a numeric socket address. There are no
preconfigured DNS seed domains, so a first node needs an explicitly supplied
peer to join an existing deployment. With no peers, a node remains isolated;
it can still mine its own valid root, but there is no built-in public chain
checkpoint that would make that root authoritative for other nodes.

### 3. What the node does at startup and while running

On startup, a node:

1. Opens its archive and revalidates saved blocks.
2. Resolves each configured seed, asks reachable peers for public peer
   candidates, and tries the resulting peers.
3. Synchronizes from a peer only if that peer advertises more cumulative work.
   The current protocol requests one block per request, starting at height
   zero; this is simple but can be slow for a long history.
4. Begins listening after startup discovery and synchronization attempts.

During operation, newly accepted blocks and transactions are relayed to the
node's configured and discovered peers on a best-effort basis. There is no
background periodic chain-sync loop: if a node misses blocks after startup, it
may need to be restarted with a reachable peer or synchronized through an
embedded API. Failed peer relays are reported in the acceptance response and
do not undo local acceptance.

Addresses received through peer gossip are treated as untrusted candidates.
Loopback, private, link-local, multicast, unspecified, and broadcast addresses
are filtered from gossip; remaining addresses are still only candidates and
may be unreachable. Explicit peer seeds can be private addresses, which is
useful for local testing. The node keeps at most 64 known peers and shares at
most 32 per response.

### 4. Start the solo miner

Run the miner against a node you control. It needs at least one payout:

```sh
cargo run --release --bin miner -- \
  --node 127.0.0.1:18444 \
  --payout '32:<64-hex-character-public-key-hash>' \
  --threads 1 \
  --randomx-mode light
```

Replace the placeholder hash with 64 hexadecimal characters. The miner
connects to the node, requests a block template, searches nonces, and submits
any block it finds. It prints mining and submission status to the terminal.
For local solo mining, leave the node running in one terminal and start the
miner in another.

#### Miner options

| Option | Meaning | Default |
| --- | --- | --- |
| `--help`, `-h` | Print miner usage. | — |
| `--node HOST:PORT` | Node to contact. Hostnames are resolved; the first resolved socket address is used. | `127.0.0.1:18444` |
| `--payout SUITE_ID:HASH[:WEIGHT]` | A coinbase destination. Required; repeat for multiple destinations. | None |
| `--threads N` | Number of nonce-search workers, from 1 through 64. | `1` |
| `--randomx-mode light\|full` | RandomX memory mode. Full mode is restricted to one worker. | `light` |
| `--poll-ms N` | How often to check whether the node's parent/template changed; must be positive. | `2000` |

For example, two destinations can split the reward in a 2:1 ratio:

```sh
cargo run --release --bin miner -- \
  --node 127.0.0.1:18444 \
  --payout '32:<first-64-hex-hash>:2' \
  --payout '33:<second-64-hex-hash>:1' \
  --threads 2 \
  --randomx-mode light \
  --poll-ms 2000
```

The payout hash is the 32-byte `public_key_hash` from the existing address/key
API, not the public key. The CLI syntax is a numeric suite ID and a hex hash;
it does not generate keys, store a wallet, or accept a key as the payout. The
hash may use upper- or lowercase hexadecimal. Weights default to 1 and must be
positive; payout addresses must be unique. Integer remainders are assigned in
the order the `--payout` options appear. Every resulting output must be
positive, and the outputs must add up exactly to the coinbase reward.
The CLI cannot check that a hash belongs to a key you control: verify it
carefully, because a typo can make the reward unspendable. If an application
already has a `KeyPair`, it can format that address for the CLI like this:

```rust
let address = keypair.address();
let hash = address
    .public_key_hash
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect::<Vec<_>>()
    .join("");
println!("--payout {}:{hash}", address.suite.wire_id());
```

#### Standardized payout suite IDs

Only standardized suites are accepted for network outputs and miner payouts:

| ID | Signature suite |
| ---: | --- |
| 32 | ML-DSA-44 (FIPS 204) |
| 33 | ML-DSA-65 (FIPS 204) |
| 34 | ML-DSA-87 (FIPS 204) |
| 35 | SLH-DSA-SHA2-128f (FIPS 205) |
| 36 | SLH-DSA-SHA2-128s (FIPS 205) |
| 37 | SLH-DSA-SHA2-192f (FIPS 205) |
| 38 | SLH-DSA-SHA2-192s (FIPS 205) |
| 39 | SLH-DSA-SHA2-256f (FIPS 205) |
| 40 | SLH-DSA-SHA2-256s (FIPS 205) |
| 41 | SLH-DSA-SHAKE-128f (FIPS 205) |
| 42 | SLH-DSA-SHAKE-128s (FIPS 205) |
| 43 | SLH-DSA-SHAKE-192f (FIPS 205) |
| 44 | SLH-DSA-SHAKE-192s (FIPS 205) |
| 45 | SLH-DSA-SHAKE-256f (FIPS 205) |
| 46 | SLH-DSA-SHAKE-256s (FIPS 205) |

The cryptographic API also exposes original Round 3 Dilithium and SPHINCS+
parameter sets for compatibility/testing, but their IDs (`1`–`15`) are not
accepted by this network's consensus rules or miner CLI.

#### What the miner does with a template

The node sends the next height, parent, target, suggested timestamp, subsidy,
block-size limit, and fee-ranked transaction candidates. It deliberately does
**not** choose the coinbase. The miner:

1. Selects candidate transactions in the node's descending fee-per-byte order.
   It may omit any candidate and skips transactions that do not fit after the
   actual coinbase is included.
2. Adds the fees of the selected transactions to the fixed subsidy.
3. Uses the configured payout provider to create the coinbase outputs and
   computes the Merkle root, with the coinbase as the first Merkle leaf.
4. Searches nonces and submits a found block to the node for full independent
   validation.

The miner keeps its current transaction set while the parent block is
unchanged. This avoids restarting work continuously as the mempool changes;
new candidates are used when it switches to a template with a new parent.
RandomX full mode allocates a large dataset and supports one worker only: the
current wrapper cannot safely share that dataset between worker threads. Each
light-mode worker also initializes its own RandomX engine, so more workers
require more memory. The binary is a solo miner; it does not implement a pool
protocol.

### 5. Use the node's peer protocol

The node binary has no command-line subcommands for querying blocks, viewing
the mempool, submitting transactions, or sending blocks. Those operations are
available through the Rust `P2pClient` API and the node's TCP protocol.

| Request | What it does | Response/notes |
| --- | --- | --- |
| `GetTip` | Gets the node's selected tip, height, network ID, and cumulative work. | Empty nodes have no height or block ID. Cumulative work is hexadecimal text. |
| `GetPeers` | Requests peer candidates. | At most 32 public addresses. |
| `GetBlocks { start_height, count }` | Gets canonical best-work blocks starting at a height. | `count` must be 1; this protocol version returns at most one block per request. |
| `GetBlock { block_id }` | Looks up a block by its RandomX ID. | May return any validated known block, including a side-branch block. |
| `GetTransaction { txid }` | Looks up a transaction or coinbase by ID. | Searches the mempool and validated block index. |
| `GetTemplate { known_template_id }` | Gets the current mining template. | May omit the template payload if the supplied template ID is unchanged. |
| `SubmitTransaction { transaction }` | Validates and offers a transaction to the mempool. | Returns `Accepted` or `Rejected`; accepted transactions are relayed best-effort. |
| `SubmitBlock { block }` | Fully validates and stores a block. | A valid side-branch block can be accepted without becoming the selected tip. |

For example, a small Rust client can query the tip and request the first
canonical block:

```rust
use std::net::SocketAddr;
use pq_pow_blockchain::{P2pClient, P2pMessage};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let peer: SocketAddr = "127.0.0.1:18444".parse()?;
    let client = P2pClient::new(peer);

    let tip = client.get_tip()?;
    println!("tip: {tip:#?}");

    let first_block = client.request(&P2pMessage::GetBlocks {
        start_height: 0,
        count: 1,
    })?;
    println!("block: {first_block:#?}");
    Ok(())
}
```

`P2pClient` also has helpers for templates, block/transaction lookups, and
block/transaction submission. Use `request(&P2pMessage::...)` for `GetPeers`
and `GetBlocks`. A transaction or block submission receives a `Rejected`
response when validation or policy fails. A block's `Accepted` response
includes whether it became the current best-work tip; acceptance alone does not
mean it won fork choice.

The protocol is one request and one response per TCP connection. Each message
is JSON preceded by a four-byte little-endian payload length; the maximum frame
is 64 MiB. Consensus hashing uses separate canonical binary encodings, not the
JSON representation. This is a custom TCP protocol, not HTTP, so `curl` is not
a node client. The wire protocol is plaintext and has no peer authentication.

### 6. Build transactions with the Rust API

The transaction model is intentionally small: ordered input outpoints,
pay-to-PQ-key-hash outputs, and one public key/signature witness per input.
`Transaction::sign` signs all inputs and outputs, and requires one signer for
each input in matching order.

The following is an API sketch; `owned_outpoint`, `sender_key`,
`recipient_address`, and the change amount must come from the caller's own
wallet/UTXO tracking:

```rust
let payment = Transaction::sign(
    &[owned_outpoint],
    vec![
        TxOutput {
            address: recipient_address,
            amount: parse_coin_amount("0.9")?,
        },
        TxOutput {
            address: sender_key.address(),
            amount: change_in_atomic_units,
        },
    ],
    &[&sender_key],
)?;

let response = client.send_transaction(payment)?;
```

Compute change from the actual input value minus all outputs; that difference
is the fee. The node checks signatures, suite, ownership, input availability,
duplicate inputs, output positivity, value conservation, and size before
accepting a transaction. The transaction is not confirmed just because it is
in the mempool.

There is no wallet, key-management CLI, address encoder, or P2P UTXO query.
An application must manage keys safely and track spendable outputs itself.
When embedding a node, `Node::chain()` exposes the validated chain API,
including UTXO lookups; a network-only wallet would need to scan blocks or
maintain its own index. `parse_coin_amount` and `format_coin_amount` handle
decimal amounts without floating point.

### 7. Embed node or mining functionality

The library exposes the same building blocks used by the binaries:

- `Node::open_default(data_dir, ConsensusParams::default())` opens persistent
  storage using this prototype's RandomX key. `Node::open` accepts an explicit
  key for embedding/testing.
- `Node::submit_transaction`, `Node::submit_block`, `Node::get_block`, and
  `Node::get_transaction` provide validated node operations. `Node::serve`
  starts the TCP listener; `Node::handle_message` handles one protocol message
  without opening a socket.
- `Node::block_template` creates a node-provided skeleton with fee-ranked
  candidates. `build_candidate_block` supplies coinbase payouts and selects
  transactions; `run_miner` runs the polling solo miner.
- `Block::new` calculates the Merkle root, and `Block::mine` searches a
  bounded number of nonces using a `RandomXEngine`. `RandomXMode::Light` and
  `RandomXMode::Full` select RandomX memory usage.
- `Blockchain::append` validates a block and updates in-memory chain state
  without the node's file-backed archive.

See the Rust API documentation generated by `cargo doc --no-deps` for types,
errors, and exact function signatures.

## Consensus and transaction details

### Amounts, fees, and outputs

- One coin is `1_000_000_000_000_000_000` atomic units. Amounts are `u128`;
  decimal parsing and formatting use no floating point.
- Each input carries its suite, public key, and signature. The signature
  commits to all input outpoints and outputs, plus that input's index and
  signature suite; the node checks that the public-key hash matches the UTXO.
- Outputs must be positive and use one of the standardized signature suites.
- A fee is total input value minus total output value. Fees are not burned: a
  block's coinbase must claim exactly the 1-coin subsidy plus every included
  transaction fee.
- There are no scripts or custom output types.
- Coinbase is a distinct block field and the first leaf in the transaction
  Merkle tree. Transactions in a block are applied before its coinbase outputs,
  so a transaction cannot spend that same block's coinbase.

### Mempool policy and block selection

- The in-memory mempool holds at most 64 transactions and is cleared on restart.
- Transactions are selected by descending fee per canonical serialized
  transaction byte. There is no separate witness discount; the encoded
  signatures and public keys count toward size. Equal fee rates are ordered by
  ascending transaction ID.
- The mempool accepts direct input-conflict replacements (full RBF) only when
  the replacement has a strictly higher fee rate than each conflict **and**
  pays more total fees than all removed conflicts combined. Replacement is
  atomic.
- Transactions cannot depend on unconfirmed mempool outputs. There is no
  minimum-fee or eviction policy.
- The node caps template candidates to leave room for block metadata and
  coinbase. The miner then checks actual encoded block size and may skip an
  oversized candidate while considering later candidates.

### Block validity, time, and fork choice

- Blocks commit to the parent, timestamp, target, and Merkle root in a
  versioned header. The Merkle tree includes the coinbase before ordinary
  transactions; transaction IDs include signatures.
- A block is accepted only after checking its parent, height, target, proof of
  work, size, Merkle root, coinbase amount, transactions, signatures, UTXO
  ownership, and value conservation.
- A timestamp may equal its parent's timestamp, but may not be earlier. A block
  later than the receiving node's current Unix time is rejected and not queued;
  a peer may resend it after that time.
- Difficulty changes every 10 blocks by default. The implementation measures
  the timestamp span from the block 10 heights earlier through the parent,
  compares it with a 600-second expected span, and clamps the measured span to
  one quarter through four times that expectation. The target comparison is
  inclusive.
- Each block contributes `floor(2^256 / (target + 1))` to cumulative work. A
  node changes its selected tip only when a validated branch has strictly more
  work. Equal-work branches do not replace the first-selected branch; valid
  losing branches remain stored and may win later if they accumulate more
  work.
- There is no configured genesis hash or trusted first block. Any root meeting
  the same consensus rules can be stored. Nodes with equal-work competing roots
  retain the one they selected first; the archive preserves acceptance order
  across restarts. The network ID distinguishes this protocol deployment, but
  is not a genesis checkpoint.

### Canonical encodings and network identity

Consensus objects use explicit canonical binary encodings with fixed
little-endian integer fields; hashing does not depend on JSON or platform
layout. The block header commits to the public BLAKE3 network ID derived from
`pq-pow-blockchain/public-testnet/v1`. The fixed RandomX seed key is
`pq-pow-blockchain-randomx-v1`. These values separate this prototype
configuration; neither establishes a trusted genesis block.

## Data and peer-protocol reference

### Stored data

- Every fully validated block is archived below `DATA_DIR/blocks`, including
  valid branches that did not become the selected chain.
- On startup, archived blocks are revalidated and the block, transaction,
  fork, and UTXO indexes are rebuilt.
- Transaction and coinbase data from validated blocks can be looked up by ID.
  A block can be fetched by ID even if it is on a side branch; height-based
  block ranges refer to the current best-work chain.
- The mempool and peer configuration are runtime state, not durable data.

### Request and response inventory

The tagged JSON protocol message names are the enum variants listed here. A
generic peer may also respond with `Rejected { reason }` to an invalid request.

| Request | Normal response |
| --- | --- |
| `GetTip` | `Tip { network_id, height, block_id, cumulative_work }` |
| `GetPeers` | `Peers { network_id, peers }` |
| `GetBlocks { start_height, count }` | `Blocks { start_height, blocks }` |
| `GetBlock { block_id }` | `BlockData { block }` |
| `GetTransaction { txid }` | `TransactionData { transaction }` |
| `GetTemplate { known_template_id }` | `TemplateData { template }` |
| `SubmitTransaction { transaction }` | `Accepted` or `Rejected` |
| `SubmitBlock { block }` | `Accepted` or `Rejected` |

`GetBlocks` currently permits a count of one. `GetBlock` and `GetTransaction`
return an optional value when the requested ID is unknown. A stored transaction
is tagged as `ordinary` or `coinbase`. `Accepted` includes an object type, ID,
optional block height and chainwork, optional best-tip status, and best-effort
relay failures.

## Before using this beyond development

The implementation is a prototype, not a production-ready public network or
wallet. The main operational and security work still required includes:

- The TCP server handles requests sequentially, with no connection,
  bandwidth, or request-rate limits. Peer communication is plaintext and
  unauthenticated; public blockchain data needs no confidentiality, but
  operators may still need peer admission and abuse controls.
- The node synchronizes during startup only. There is no background resync,
  durable mempool, wallet, address-index or UTXO RPC, transaction-construction
  CLI, or pool-mining protocol.
- Each known branch keeps a full UTXO snapshot in memory. The file-per-block
  archive has no pruning or indexed database.
- The initial proof-of-work target is deliberately easy for development, and
  the RandomX seed key is fixed. Real deployment requires a reviewed
  difficulty/seed policy, network identity, and consensus specification.
- No DNS seed domains or independent seed operators are configured.
- The consensus rules and cryptographic dependencies have not received an
  independent security audit.

These are concrete implementation and deployment gaps; plaintext transport is
not itself a defect for a transparent blockchain.

## Tests

The test suite covers decimal precision and parsing, PQ key/signature paths,
transaction signing and tampering, canonical size accounting, coinbase/Merkle
commitments, RandomX-backed block acceptance, UTXO ownership and conservation,
duplicate/missing inputs, future and equal timestamps, difficulty clamps and
retarget scheduling, fork reorganization, peer framing and requests, mempool
fee selection and replacement, miner payout splitting and CLI parsing, and
persistent block reload.
