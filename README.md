# PQ PoW Blockchain

A Rust prototype of a proof-of-work UTXO blockchain that pays outputs to
post-quantum public-key hashes. It includes transaction/block validation,
RandomX proof of work, persistent block storage, a small TCP peer protocol,
transaction relay, chain synchronization, and cumulative-work fork choice.

## Monetary units and consensus defaults

- **Precision:** 18 decimal places. Amounts are integer `u128` atomic units;
  one whole coin is `1_000_000_000_000_000_000` atomic units. Use
  `parse_coin_amount` and `format_coin_amount`; neither uses floating point.
- **Subsidy:** one whole coin (`10^18` atomic units) per block. Transaction fees
  (inputs minus outputs) are added to the miner's coinbase reward. The coinbase
  must claim exactly the subsidy plus all fees from transactions in the block.
- **PoW:** RandomX with a fixed prototype seed key. Block IDs are RandomX hashes
  of canonical header encodings. The public testnet ID is the BLAKE3 hash of
  `pq-pow-blockchain/public-testnet/v1`; it is included in each header's PoW
  preimage and advertised by peers. It separates deployments but does not pin a
  genesis root or grant it special authority.
- **Difficulty:** Bitcoin-style target retargeting every 10 blocks, targeting
  60 seconds per block. The measured timespan is clamped to ¼×–4× the expected
  timespan. The default initial target is deliberately easy for development.
- **Timestamps:** a block's timestamp may equal, but not precede, its parent's.
  A block later than the node's current Unix time is rejected and not stored;
  the peer may resend it after that time. Future blocks do not block validation
  of other blocks.
- **Fork choice:** select the branch with the greatest cumulative work, where
  each block contributes `floor(2^256 / (target + 1))`. A node changes its
  current branch only for strictly greater cumulative work; equal-work branches
  do not displace the branch the node observed first. Valid side branches are
  retained and can become canonical if they later exceed the current work.
- **Size limits:** fixed maximum of 1 MiB per ordinary transaction and 4 MiB
  per encoded block (including coinbase, keys, and signatures). Oversized
  blocks are rejected, without a reward penalty.

## Transactions and blocks

- **Addresses:** algorithm identifier plus a domain-separated BLAKE3 hash of a
  public key. An output can only be spent by the matching key and signature
  suite; there are no scripts.
- **Signatures:** original Round 3 Dilithium levels 2/3/5 and SPHINCS+ simple
  parameter sets, plus standardized ML-DSA-44/65/87 and all twelve SLH-DSA
  FIPS 205 parameter sets are available in the cryptographic API. The public
  testnet consensus accepts only the standardized ML-DSA and SLH-DSA suites;
  legacy schemes are not valid payment addresses on this network.
- **Transactions:** ordered outpoints and amount/address outputs. Each input
  carries its algorithm, public key, and signature; the signature commits to
  every input outpoint, every output, its input index, and its suite. The
  validator checks the public-key hash against the UTXO being spent. Fees equal
  total inputs minus total outputs and are paid entirely to the miner when
  claimed in the coinbase. Mempool block-template selection uses descending
  fee per serialized transaction byte; there is no separate witness discount,
  so serialized size is also the virtual size. Full-RBF replaces direct input
  conflicts only when the replacement has a strictly higher fee rate than each
  conflict and pays more total fees than all removed transactions combined.
- **Coinbase:** one distinct coinbase field exists in every block. It includes
  the block height and outputs, and is the first leaf of the transaction Merkle
  tree. Coinbase outputs are not spendable until the next block in this
  prototype.

Consensus encodings are explicit and little-endian where numeric values occur;
consensus hashes do not depend on JSON, serde, or platform-native struct layout.
Merkle leaf and node hashes use distinct domain prefixes. Transaction IDs
include signatures, so changing an authorization witness changes the ID.

## Peers and storage

The initial peer protocol is synchronous TCP with one JSON request and one
response per connection, framed by a four-byte little-endian length. It supports
tip/chainwork queries, bounded canonical block ranges, block and transaction
lookup, block and transaction submission, and best-effort relay to configured
peers. Nodes can resolve configured peer seed hostnames, request candidate peer
addresses from them, and query those discovered peers. Shared addresses are
untrusted candidates; loopback, private, link-local, multicast, unspecified, and
broadcast addresses are filtered, and every block/transaction is validated
locally. A node synchronizes from a peer only when that peer advertises more
cumulative work. Frames are capped at 64 MiB.

Every fully validated block, including valid side branches, is saved as a
separate JSON file below `<data-dir>/blocks`. On startup, the node revalidates
the archive and rebuilds the block, transaction, fork, and UTXO indexes. Past
transactions can be queried by ID because their containing blocks are retained.
The mempool itself is in-memory only.

There is no hard-coded genesis checkpoint. Any independently rooted sequence
of valid blocks competes under the same cumulative-work rule; a node can switch
to a competing root if its valid branch has strictly more work. When roots have
equal work, a node keeps the root it observed first; that tie preference does not
give the root any extra cumulative work. The local archive records block
acceptance order so this tie preference survives a restart.

## Build and run

RandomX and legacy PQCrypto dependencies build native code. A Rust toolchain, a
C/C++ toolchain, CMake, and GNU Make are required.

```sh
cargo test
cargo run -- --node ./pq-pow-data 127.0.0.1:18444
```

The node accepts a data directory, bind address, and zero or more peer seed
hostnames or socket addresses. It resolves seeds, queries them for peer
addresses, and synchronizes/relays to discovered peers. To connect a second local node, run it in
another terminal with:

```sh
cargo run -- --node ./pq-pow-data-b 127.0.0.1:18445 127.0.0.1:18444
```

Run the standalone solo miner against a node you control:

```sh
cargo run --release --bin miner -- \
  --node 127.0.0.1:18444 \
  --payout 32:<64-hex-character-public-key-hash> \
  --threads 1 \
  --randomx-mode light
```

`--payout` uses the existing suite-tagged address semantics: a standardized
signature-suite wire ID (`32`–`46`), a 32-byte public-key hash (not the public
key), and an optional positive integer weight. Repeat the option for multiple
payout addresses, for example `--payout 32:<hash>:2 --payout 33:<hash>:1`.
Weights split the coinbase exactly, with any indivisible remainder assigned in
argument order. The miner obtains the node's fee-rate-ranked candidate list,
chooses the coinbase outputs, builds the Merkle root, and may omit transactions
that do not fit. The node still independently validates every submitted block.
The CLI accepts hashes produced by the existing address/key API; it does not
create or manage wallet keys.

RandomX light mode is the default. Full mode uses substantially more memory
and is limited to one worker because this RandomX wrapper cannot safely share a
dataset between workers. Each light-mode worker also initializes its own
RandomX engine. The miner holds its transaction set stable while the parent
block is unchanged, avoiding continuous restarts as the mempool changes; it
refreshes the template when a new parent is available.

The crate API can also be embedded:

1. Generate a `KeyPair` for a `SignatureSuite`, then obtain its `Address`.
2. Create a `CoinbaseTransaction` paying `BLOCK_SUBSIDY`.
3. Use `Transaction::sign` with one keypair for every input and the desired
   outputs.
4. Construct a block using `Block::new`, initialize `RandomXEngine` with
   `RANDOMX_KEY`, mine with `Block::mine`, and submit it to a `Node` or
   `Blockchain`.

## Production deployment status

The peer protocol carries public blockchain data in plaintext; confidentiality
is neither expected nor required. Peer authentication is a separate choice about
peer admission and abuse resistance, not data secrecy.

This implementation is still a prototype, not safe to deploy for real funds.
Production readiness requires resolving and testing several issues that cannot
be replaced by removing a documentation section:

- The TCP server handles requests sequentially, and there are no connection,
  bandwidth, or request-rate limits.
- The mempool is limited to 64 transactions but is memory-only; there is no
  durable transaction queue, minimum-fee/eviction policy, or wallet API.
- Every known branch retains a complete UTXO snapshot, which scales poorly in
  memory. The file-per-block archive also has no pruning or indexed database.
- The development proof-of-work target and fixed RandomX seed are not configured
  for a real network. Difficulty, seed policy, and network identity need a
  reviewed consensus specification.
- No DNS seed domains are configured yet. Until independent seed operators
  publish domains, startup still requires manually supplied peer hostnames or
  addresses; DNS resolution and address gossip are supported.
- There is no wallet or transaction-construction interface, and the consensus
  rules and cryptographic dependencies have not received an independent audit.

These are engineering and deployment requirements; plaintext transport itself
is not a defect for a transparent blockchain.

## Tests

The test suite covers decimal precision and parsing, PQ key/signature paths,
transaction signing and tampering, canonical size accounting, coinbase/Merkle
commitments, RandomX-backed block acceptance, UTXO ownership and conservation,
duplicate/missing inputs, future/equal timestamps, difficulty clamps and
retarget scheduling, fork reorganization, peer framing and requests, and
persistent block reload.
