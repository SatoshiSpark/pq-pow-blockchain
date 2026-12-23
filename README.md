# PQ PoW Blockchain

A Rust prototype of a proof-of-work UTXO blockchain with RandomX mining and
payments to post-quantum public-key hashes. The repository includes a validating
node, a solo-miner binary, persistent block files, and a small TCP peer
protocol.

> **Status:** experimental public-testnet software. It is not audited and is
> not suitable for real funds. See [Before using this beyond development](#before-using-this-beyond-development).

**Jump to:** [Build and test](#build-and-test) · [Node and miner](#usage-node-and-miner) · [Wallet](#5-wallet-cli) · [Explorer](#6-browser-explorer) · [Consensus](#consensus-and-transaction-details) · [Peer protocol](#data-and-peer-protocol-reference) · [Current gaps](#before-using-this-beyond-development)

## What the defaults mean

| Area | Current behavior |
| --- | --- |
| Currency | 18 decimal places; amounts are integer `u128` atomic units. One coin is `10^18` units. |
| Block reward | Fixed subsidy of 1 coin plus all fees in the block. The coinbase must claim exactly that sum. |
| Proof of work | RandomX; the prototype uses a fixed seed key and an intentionally easy initial target. |
| Difficulty | Retarget every block toward 20 seconds per block using up to the previous 1,000 blocks; measured time is clamped to ¼×–4× the expected span. |
| Block size | 4 MiB maximum encoded block; 1 MiB maximum encoded ordinary transaction. Oversize blocks are rejected, not reward-penalized. |
| Payments | Scriptless outputs to a suite-tagged, domain-separated BLAKE3 hash of a public key. Consensus accepts standardized ML-DSA and SLH-DSA suites only. |
| Fork choice | A branch replaces the current choice only when it has strictly more cumulative work. Equal work preserves the branch the node selected first. |
| Genesis | No hard-coded genesis checkpoint or privileged first block. Independently rooted valid chains compete by cumulative work. |

These are the executable defaults, not a finished production-network
specification. The node binary uses them directly; an embedded application can
pass custom `ConsensusParams`, but its peers must use compatible rules. The
difficulty and block-time defaults are consensus rules: nodes following the
same chain must upgrade together. Archives created under the former schedule
are revalidated on startup and may fail validation; use a new data directory
when switching schedules. The sections below explain how to run the binaries,
what their interfaces expose, and what they do not provide.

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
cargo run [--release] --bin pq-pow-blockchain -- --node [DATA_DIR] [BIND_ADDR] [PEER_IP:PORT|HOST.onion:PORT ...]
```

The default mode uses a running Tor SOCKS proxy at `127.0.0.1:9050` for
outbound peer and Nostr relay connections. For local testing without Tor, opt
into direct networking explicitly:

```sh
cargo run --release --bin pq-pow-blockchain -- --node ./pq-pow-data 127.0.0.1:18444 --clearnet-only --no-nostr
```

The process stays in the foreground and listens until stopped. At startup it
prints its selected tip and mempool count; it does not provide an interactive
console or a live status dashboard.

| Argument | Meaning | Default |
| --- | --- | --- |
| `--node` | Required marker that selects node mode. | None |
| `DATA_DIR` | Directory for the node's block archive. | `pq-pow-data` |
| `BIND_ADDR` | Numeric IP-and-port address to listen on. | `127.0.0.1:18444` |
| `PEER_IP:PORT` or `HOST.onion:PORT` | Optional peer seed; repeat for more peers. Hostnames are accepted only in clearnet mode to avoid local DNS lookups. | None |
| `--socks5 PROXY_ADDR` | Tor SOCKS5 proxy for all outbound peer and Nostr relay connections. No clearnet fallback is attempted if the proxy fails. | `127.0.0.1:9050` |
| `--allow-clearnet` | Connect to IP peers directly; onion peers and Nostr relays still use Tor. This exposes your IP to direct peers. | Off |
| `--clearnet-only` | Bypass Tor for IP peers and Nostr relays. Onion peers cannot be dialed. | Off |
| `--no-nostr` | Disable Nostr relay discovery and announcements. | Nostr enabled |
| `--nostr-relay URL` | Add a Nostr relay; repeat to add several. Combine with `--nostr-no-default-relays` to replace the built-in list. | Built-in list |
| `--nostr-no-default-relays` | Disable the built-in Nostr relay list; add at least one relay with `--nostr-relay`. | Defaults on |
| `--nostr-remove-relay URL` | Remove a URL from the built-in or explicitly added relay list; repeat as needed. | None |
| `--onion-address HOST.onion:PORT` | Publish this node's externally configured Tor v3 hidden service. Configure its `HiddenServicePort` mapping separately. | None |

The node's block archive is written under `DATA_DIR/blocks`. It contains one
JSON file per accepted block, including valid side branches, plus an
arrival-order file used to preserve equal-work fork preference. The node also
keeps `DATA_DIR/utxo.redb`, a redb database containing the materialized
best-chain UTXO set. Each accepted block commits its UTXO additions/removals
and best-chain tip in one database transaction; reorgs undo detached blocks
and apply the new branch in order. On restart, the node revalidates the block
archive and checks or rebuilds the UTXO database before serving requests. The
mempool is **not** persisted. Discovered peer addresses are cached in
`DATA_DIR/peers.json` and reused at startup.

If you run the node binary without `--node`, it prints the usage line and
defaults. For example:

```sh
cargo run --bin pq-pow-blockchain -- --help
```

### 2. Connect local nodes

Use a different data directory and bind port for each node. Start the first
node as above, then start a second one in another terminal:

```sh
cargo run --release --bin pq-pow-blockchain -- --node ./pq-pow-data-b 127.0.0.1:18445 127.0.0.1:18444 --clearnet-only --no-nostr
```

The second node connects to the first, asks it for peer candidates, and tries to
synchronize before it begins listening. Because this example is on one
computer, `127.0.0.1` is appropriate. For a reachable network node, bind to an
interface that accepts the desired connections (for example
`0.0.0.0:18444`) and allow the port through your firewall. If the node is
behind NAT and should accept unsolicited public TCP connections, the router
must also forward the P2P port. A directly assigned public IP does not need
router forwarding. Outbound connections and onion services do not require
public P2P port forwarding. Binding to a public interface can expose the
listener to clearnet callers even when outbound connections use Tor. The peer
protocol does not authenticate peers.

#### Tor-only networking and onion services

By default, all outbound peer TCP connections and Nostr relay WebSockets use
the local SOCKS5 proxy at `127.0.0.1:9050`. Run Tor separately; the node does
not start it or silently fall back to clearnet if the proxy is unavailable.
`--socks5 PROXY_ADDR` changes the proxy address. Numeric IP peer seeds are
passed through SOCKS. In Tor-only mode, hostname seeds are rejected rather
than resolved locally; use an IP address or `.onion` hostname. This avoids
local DNS lookups. `--allow-clearnet` sends IP peer connections directly while
retaining Tor for onion peers and Nostr relays. This reveals the node's egress
IP to directly connected peers and resolves hostname seeds locally.
`--clearnet-only` sends IP peer and Nostr relay connections directly, also
resolving hostnames locally; onion peers cannot be dialed in this mode.

To publish this node as an onion peer, configure a hidden service in the
separately running Tor daemon and map it to the local P2P listener:

```text
HiddenServiceDir /var/lib/tor/pq-pow-node
HiddenServicePort 18444 127.0.0.1:18444
```

Restart Tor, read the hostname from that hidden-service directory, then run:

```sh
cargo run --release --bin pq-pow-blockchain -- \
  --node ./pq-pow-data 127.0.0.1:18444 \
  --onion-address HOST.onion:18444
```

No router port forwarding is needed for an onion service: Tor accepts the
onion-side connection and forwards it to the local listener. Keep the hidden
service key/directory private; Tor, not this node, creates and stores it.
Configure `HiddenServicePort` to match the port in `--onion-address`.

#### Nostr onion discovery

Nostr discovery is enabled by default. At startup, the node queries the built-in
relay list for signed events tagged with this chain's network ID, then attempts
to connect to the returned onion endpoints through Tor. When
`--onion-address` is set, the node signs and publishes its own address to the
relays and refreshes that announcement daily. The signing key is generated
once and stored with owner-only permissions in
`DATA_DIR/nostr-signing-key`; keep it to preserve the node's Nostr identity.
No initial blockchain peer address or inbound public P2P port is needed; new
nodes can find one another through relays and connect over Tor. Nodes can also
learn addresses from manually supplied peers or ordinary peer exchange.

Relay URLs are configurable. Add a relay, replace the defaults, or remove a
default relay with:

```sh
# Add a relay alongside the built-in list.
cargo run --release --bin pq-pow-blockchain -- --node ./pq-pow-data \
  --nostr-relay wss://relay.example

# Use only explicitly listed relays.
cargo run --release --bin pq-pow-blockchain -- --node ./pq-pow-data \
  --nostr-no-default-relays --nostr-relay wss://relay.example
```

Nostr relays store signed discovery events, not blockchain traffic. Events
contain the public onion address and a network-specific tag; the relay can see
that content. The node verifies event signatures, expiration, network tag, and
onion address syntax, but a candidate is still untrusted until normal P2P
network-ID validation succeeds. Relay URLs are external infrastructure
dependencies; with the default SOCKS proxy, connections to them go through Tor.
The node performs no UDP DHT lookups or announcements.

#### Discovery routes and privacy

Here, the exposed IP is the public address seen by a direct clearnet peer or
relay. If a full-tunnel VPN carries that traffic, it is generally the VPN's
public exit address, not the user's home address.

| Route | Manual peer needed? | How discovery works and what it exposes |
| --- | --- | --- |
| Direct inbound public TCP | No seed is needed to accept connections, but callers need the address. | A public listener behind NAT usually needs router port forwarding plus a firewall rule. Binding a public interface may expose it even if outbound traffic uses Tor. |
| Configured peer seed | Yes. The operator supplies an IP or onion address. | Default connections go through Tor; the peer sees a Tor exit or an onion connection. `--allow-clearnet` sends IP peers directly, exposing the node's egress IP. |
| Cached peers (`peers.json`) | Not on later starts, if peers were previously learned. | The cache is local. New peers come from manual seeds, peer exchange, or Nostr. Default outbound connections use Tor. |
| Peer exchange | No additional manual address after connecting to one peer. | Connected blockchain peers exchange IP and onion candidates. IP peers use Tor by default; onion peers always require the SOCKS proxy. |
| Nostr onion discovery | No manual blockchain peer or relay in default mode. | Queries configured Nostr relays for signed, network-tagged onion events. Relays store public discovery metadata but do not relay P2P traffic. Relay connections use Tor by default. No node needs a public P2P port when reachable through its onion service. |
| Clearnet-only (`--clearnet-only`) | Same discovery sources as normal mode. | Peer and relay connections are direct; DNS and IP metadata are visible to network endpoints. Onion peers cannot be reached. |

The default SOCKS5 proxy handles all outbound peer and Nostr relay TCP
connections. If it is unavailable, connections fail rather than silently going
direct. Onion service hosting is configured externally with Tor's
`HiddenServicePort`; no public router forwarding is required.

To join without manually supplying a peer:

```sh
cargo run --release --bin pq-pow-blockchain -- \
  --node ./pq-pow-data 127.0.0.1:18444 --onion-address HOST.onion:18444
```

To opt in to direct IP peer connections while keeping Nostr relays and onion
peers on Tor, add `--allow-clearnet`. To route IP peers and relays directly,
add `--clearnet-only`; this cannot dial onion peers.

### 3. What the node does at startup and while running

On startup, a node:

1. Opens its archive and revalidates saved blocks.
2. Loads cached peers, processes configured IP/onion seeds, queries Nostr
   relays, and asks reachable peers for IP and onion candidates. Outbound
   connections use Tor by default. If `--onion-address` is set, the node
   announces that endpoint to reachable peers and publishes a signed,
   expiring Nostr event.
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

Addresses received through peer exchange or Nostr are treated as untrusted
candidates.
Loopback, private, link-local, multicast, unspecified, and broadcast IP
addresses are filtered from peer exchange; onion endpoints must be
syntactically valid Tor v3 hostnames. All discovered endpoints are still
untrusted and may be unreachable. Explicit IP peer seeds can be private
addresses, which is useful for local testing with `--allow-clearnet`. The node
keeps at most 64 known endpoints and shares at most 32 per response.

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

### 5. Wallet CLI

The wallet CLI generates standardized PQ keypairs, stores secret keys in an
encrypted file, queries a node for address data, and constructs and submits
payments. It does not expose a server or provide custody/recovery services.

Create a wallet:

```sh
cargo run --release --bin wallet -- init \
  --wallet ./pq-wallet.json --suite 32 --label primary
```

The wallet prompts twice for a passphrase without echoing it. Use at least 12
characters; use a longer, unique passphrase if possible. The file is encrypted
with Argon2id (64 MiB, three iterations) and XChaCha20-Poly1305, with a random
salt and nonce. On Unix, the wallet file is restricted to owner read/write
permissions. Protect backups as carefully as the original: there is no
password reset or recovery key. Creating a wallet never overwrites an
existing file. `--suite` accepts only standardized consensus suite IDs 32–46
and defaults to 32 (ML-DSA-44).

Manage wallet keys and passphrases:

```sh
cargo run --release --bin wallet -- list --wallet ./pq-wallet.json
cargo run --release --bin wallet -- new-address \
  --wallet ./pq-wallet.json --suite 35 --label sphincs-backup
cargo run --release --bin wallet -- change-passphrase --wallet ./pq-wallet.json
```

Each command prompts for the passphrase. `new-address` adds a key to the same
encrypted wallet. `change-passphrase` prompts for the current passphrase and
twice for the new one. Addresses use `SUITE_ID:64_HEX_CHARACTERS`, for example
`32:<64-hex-character-public-key-hash>`. This simple form has no checksum, so
copy addresses carefully.

Query confirmed balance and activity from the node:

```sh
cargo run --release --bin wallet -- balance \
  --wallet ./pq-wallet.json --node 127.0.0.1:18444
cargo run --release --bin wallet -- history \
  --wallet ./pq-wallet.json --node 127.0.0.1:18444 --limit 50
```

The default node is `127.0.0.1:18444`. Balance shows each address's confirmed
balance and available balance; outputs reserved by mempool transactions are
excluded from the available amount. History lists confirmed canonical-chain
activity, newest first. It defaults to 100 entries per address; `--limit`
sets a positive maximum. Unconfirmed incoming payments are not included.
Before querying or submitting, the wallet checks that the node reports this
protocol deployment's network ID.

Send a payment by specifying exactly one fee option:

```sh
# --fee is a coin amount with up to 18 decimal places
cargo run --release --bin wallet -- send \
  --wallet ./pq-wallet.json --node 127.0.0.1:18444 \
  --to '32:<64-hex-character-public-key-hash>' --amount 0.25 --fee 0.001

# --fee-rate is an integer number of atomic units per serialized byte
cargo run --release --bin wallet -- send \
  --wallet ./pq-wallet.json --node 127.0.0.1:18444 \
  --to '35:<64-hex-character-public-key-hash>' --amount 0.25 --fee-rate 2

# Zero fee is valid and explicit
cargo run --release --bin wallet -- send \
  --wallet ./pq-wallet.json --node 127.0.0.1:18444 \
  --to '32:<64-hex-character-public-key-hash>' --amount 0.25 --fee 0
```

The wallet fetches spendable UTXOs, selects owned outputs largest-first, signs
the transaction, returns change to its first address, and submits it to the
node. The signed canonical size (including PQ keys and signatures) is used for
rate-based fees. An accepted transaction is in the mempool, not yet confirmed.
Zero-fee transactions are valid and there is no minimum-fee rule, but a
conflicting transaction can only be replaced under the node's stricter RBF
fee policy. Passphrases are never accepted as command-line arguments; unlocked
keys do reside in process memory while the command runs. Run
`cargo run --bin wallet -- --help` for the synopsis.

#### Android wallet app

The Android app is the Rust/Slint package in `wallet-app`. The steps below
build a debug APK for 64-bit ARM devices on Linux x86-64. They assume Rust,
the Android NDK, `curl`, and `bsdtar` are installed. Set the NDK path to the
location used by your system; for the Arch Linux AUR package used here:

```sh
export ANDROID_HOME="$HOME/.local/share/android-sdk"
export ANDROID_NDK_HOME=/opt/android-ndk
```

Use a user-writable SDK directory if the system SDK under `/opt` is
root-owned. Install the current Android Command-line Tools archive from
[Google's Android Studio downloads](https://developer.android.com/studio#command-line-tools-only),
extracting it so `cmdline-tools/latest/bin/sdkmanager` exists. For example,
on Linux x86-64:

```sh
tmp_dir="$(mktemp -d)"
curl -fL \
  https://dl.google.com/android/repository/commandlinetools-linux-13114758_latest.zip \
  -o "$tmp_dir/commandlinetools.zip"
bsdtar -xf "$tmp_dir/commandlinetools.zip" -C "$tmp_dir"
mkdir -p "$ANDROID_HOME/cmdline-tools"
mv "$tmp_dir/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
rm "$tmp_dir/commandlinetools.zip"
rmdir "$tmp_dir"
```

The legacy `tools/bin/sdkmanager` bundled with older SDK packages is not
compatible with recent Java versions; use the current command-line tools
instead. Accept the SDK licenses, then install the packages:

```sh
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" \
  --sdk_root="$ANDROID_HOME" --licenses
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" \
  --sdk_root="$ANDROID_HOME" --install \
  "platforms;android-30" "build-tools;36.1.0" "platform-tools"
```

Platform 30 is required by the current `cargo-apk` build configuration.
Platform-Tools are only needed if you want to install or debug on a connected
device. Add a Rust Android target and install the APK builder:

```sh
rustup target add aarch64-linux-android
cargo install --locked --version 0.10.0 cargo-apk
```

With NDK r30, the Rust Android linker may not include the NDK compiler
builtins archive required by RandomX's ARM64 JIT (`__clear_cache`). Pass that
archive through `RUSTFLAGS` before building:

```sh
NDK_CLANG="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
CLANG_RESOURCE_DIR="$("$NDK_CLANG" --print-resource-dir)"
export RUSTFLAGS="-C link-arg=$CLANG_RESOURCE_DIR/lib/linux/libclang_rt.builtins-aarch64-android.a"
```

Build from the app directory. `--lib` selects the Android `cdylib` target,
avoiding the separate desktop binary target:

```sh
cd wallet-app
cargo apk build --lib --target aarch64-linux-android
```

The signed debug APK is written to
`wallet-app/target/debug/apk/pq-pow-wallet.apk` (relative to the repository
root). To install it on a connected, authorized device:

```sh
"$ANDROID_HOME/platform-tools/adb" install -r \
  target/debug/apk/pq-pow-wallet.apk
```

A release APK requires a release keystore configured under
`[package.metadata.android.signing.release]` in `wallet-app/Cargo.toml`;
without it, build the debug APK as above.

### 6. Browser explorer

The read-only explorer serves node data locally. Start a node, then run:

```sh
cargo run --release --bin explorer -- \
  --node 127.0.0.1:18444 --bind 127.0.0.1:8080
```

Open <http://127.0.0.1:8080/>. The defaults are node `127.0.0.1:18444` and
bind address `127.0.0.1:8080`; startup checks that the node reports this
network's ID. Available pages:

| Page | Contents |
| --- | --- |
| `/` | Network ID, selected tip, cumulative work, and recent canonical blocks. |
| `/blocks` | Canonical blocks, newest height first, 20 per page. |
| `/transactions` | Confirmed ordinary and coinbase transactions, newest first, 20 per page. |
| `/block?hash=<64-hex-id>` | A known block's header, confirmation count, coinbase, transactions, and outputs; known side-branch blocks can be opened by ID. |
| `/tx?hash=<64-hex-id>` | Transaction or coinbase details, confirmation count, inputs, outputs, public keys, and signatures. |
| `/address?suite=32&hash=<64-hex-hash>` | Confirmed/available balance, UTXOs, and canonical activity, with independent 100-item pages. |
| `/mempool` | Unconfirmed transactions in fee-rate order, including fees, exact fee-rate ratios, and sizes. |

Use the header forms to search block IDs, transaction IDs, and
suite-tagged address hashes. The UI follows the node's current canonical
best-work chain, which may change after a reorganization. Address data is
computed by scanning the chain on each request rather than from a persistent
address index, so address pages can be slow on long histories. Blocks are
fetched one at a time through the current P2P protocol. Block heights increase
with time: newer-block navigation moves to higher heights, while older-block
navigation moves toward height zero. Confirmation counts include the block
itself: a transaction in the current tip's block has one confirmation, and
each later block adds one. Side-branch blocks and transactions not in the
selected best-work chain show zero confirmations. The theme button follows the
browser's light/dark preference by default and remembers your override in that
browser.

The default binding is loopback. `--bind` accepts a numeric socket address;
binding elsewhere warns that there is no authentication or access control.
Do not expose it directly to an untrusted network. The explorer is read-only
and does not relay transactions, mine, or ask for wallet secrets. It does not
load third-party scripts or styles. Run
`cargo run --bin explorer -- --help` for options.

### 7. Use the node's peer protocol

The node binary has no command-line subcommands for querying blocks,
submitting transactions, or sending blocks. These operations are available
through the Rust `P2pClient` API and TCP protocol. The wallet and explorer use
the address and mempool queries below.

| Request | What it does | Response/notes |
| --- | --- | --- |
| `GetTip` | Gets the node's selected tip, height, network ID, and cumulative work. | Empty nodes have no height or block ID. Cumulative work is hexadecimal text. |
| `GetPeers` | Requests peer candidates. | At most 32 public IP and onion endpoints combined. |
| `AnnounceOnionPeer { network_id, peer }` | Offers this node's Tor v3 endpoint for peer exchange. | Accepted endpoints are cached and returned by later `GetPeers` requests. |
| `GetAddressSummary { address }` | Gets confirmed/available balance and output/activity counts. | Canonical-chain scan; available balance excludes outputs reserved by mempool spends. |
| `GetAddressUtxos { address, offset, limit }` | Gets a page of current address UTXOs. | Page limit is 1–100; includes a mempool-reserved flag. |
| `GetAddressHistory { address, offset, limit }` | Gets newest-first canonical address activity. | Page limit is 1–100. |
| `GetMempool` | Gets compact summaries of unconfirmed transactions in fee-rate order. | Current in-memory mempool; fetch full transaction details separately by ID. |
| `GetBlocks { start_height, count }` | Gets canonical best-work blocks starting at a height. | `count` must be 1; this protocol version returns at most one block per request. |
| `GetBlock { block_id }` | Looks up a block by its RandomX ID. | May return any validated known block, including a side-branch block. |
| `GetTransaction { txid }` | Looks up a transaction or coinbase by ID. | Searches the mempool and validated block index; returns confirmations and the validated fee for ordinary transactions. |
| `GetTemplate { known_template_id }` | Gets the current mining template. | May omit the template payload if the supplied template ID is unchanged. |
| `SubmitTransaction { transaction }` | Validates and offers a transaction to the mempool. | Returns `Accepted` or `Rejected`; accepted transactions are relayed best-effort. |
| `SubmitBlock { block }` | Fully validates and stores a block. | A valid side-branch block can be accepted without becoming the selected tip. |

Onion announcements require peer support for the newer protocol message; older
peers may reject or close the connection. Announcement failures are reported
without aborting node startup.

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

`P2pClient` also has helpers for templates, address summaries, UTXO/history
pages, mempool data, block/transaction lookups, and block/transaction
submission. Use `request(&P2pMessage::...)` for `GetPeers` and `GetBlocks`.
A transaction or block submission receives a `Rejected` response when
validation or policy fails. A block's `Accepted` response includes whether it
became the current best-work tip; acceptance alone does not mean it won fork
choice.

The protocol is one request and one response per TCP connection. Each message
is JSON preceded by a four-byte little-endian payload length; the maximum frame
is 64 MiB. Consensus hashing uses separate canonical binary encodings, not the
JSON representation. This is a custom TCP protocol, not HTTP, so `curl` is not
a node client. The wire protocol is plaintext and has no peer authentication.

### 8. Build transactions with the Rust API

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

The wallet binary and encrypted wallet API provide basic key management and
transaction construction. The wire address syntax has no checksum and must be
displayed carefully. Address queries currently scan the canonical chain, and
the wallet does not implement coin control, unconfirmed change chaining, or
automatic fee bumping. `parse_coin_amount` and `format_coin_amount` handle
decimal amounts without floating point.

### 9. Embed node or mining functionality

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
- Difficulty is recalculated for every block by default, using up to the
  previous 1,000 blocks on that block's branch. Before 1,000 blocks are
  available, it uses all preceding blocks; with fewer than two preceding
  blocks, the target remains unchanged. It measures the timestamp span from the
  oldest block in the window through the parent and compares it with
  `(block_count - 1) × 20 seconds`. The measured span is clamped to one quarter
  through four times that expectation. The target comparison is inclusive.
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
- The mempool is runtime-only; discovered and configured peer endpoints are
  cached in `DATA_DIR/peers.json`.
- Address UTXO, balance, and activity queries are rebuilt by scanning the
  selected chain; there is no separate persistent address index.

### Request and response inventory

The tagged JSON protocol message names are the enum variants listed here. A
generic peer may also respond with `Rejected { reason }` to an invalid request.

| Request | Normal response |
| --- | --- |
| `GetTip` | `Tip { network_id, height, block_id, cumulative_work }` |
| `GetPeers` | `Peers { network_id, peers, onion_peers }` |
| `AnnounceOnionPeer { network_id, peer }` | `OnionPeerAnnouncement { network_id, accepted }` |
| `GetAddressSummary { address }` | `AddressSummaryData { summary }` |
| `GetAddressUtxos { address, offset, limit }` | `AddressUtxosData { address, offset, total, utxos }` |
| `GetAddressHistory { address, offset, limit }` | `AddressHistoryData { address, offset, total, entries }` |
| `GetMempool` | `MempoolData { transactions }` |
| `GetBlocks { start_height, count }` | `Blocks { start_height, blocks }` |
| `GetBlock { block_id }` | `BlockData { block }` |
| `GetTransaction { txid }` | `TransactionData { transaction, confirmations, fee }` |
| `GetTemplate { known_template_id }` | `TemplateData { template }` |
| `SubmitTransaction { transaction }` | `Accepted` or `Rejected` |
| `SubmitBlock { block }` | `Accepted` or `Rejected` |

`GetBlocks` currently permits a count of one. `GetBlock` and `GetTransaction`
return an optional value when the requested ID is unknown. A stored transaction
is tagged as `ordinary` or `coinbase`. Transaction confirmation counts include
the containing block; transactions outside the current best-work chain report
no count. `fee` is the input-minus-output amount for ordinary transactions and
is `None` for coinbase or unknown transactions; older peers may omit it.
`Accepted` includes an object type, ID,
optional block height and chainwork, optional best-tip status, and best-effort
relay failures. Address query page limits are validated and capped at 100;
their counts and activity include only the selected canonical chain.

## Before using this beyond development

The implementation is a prototype, not a production-ready public network or
wallet. The main operational and security work still required includes:

- The TCP server handles requests sequentially, with no connection,
  bandwidth, or request-rate limits. Peer communication is plaintext and
  unauthenticated; public blockchain data needs no confidentiality, but
  operators may still need peer admission and abuse controls.
- The node synchronizes during startup only. There is no background resync,
  durable mempool, or pool-mining protocol. Address queries and explorer pages
  scan the selected chain rather than using a persistent address index.
- Branch UTXO snapshots structurally share unchanged map nodes, and canonical
  reorganizations update transaction indexes only across the changed suffix.
  The durable `utxo.redb` table is keyed by transaction ID and output index;
  transitions verify removed outputs and commit atomically.
  The block archive remains one JSON file per block and has no pruning or
  indexed block database. Startup replays that archive in acceptance order
  without buffering the whole modern archive's block bodies in memory.
- The wallet is a basic encrypted key store and transaction CLI, not an
  audited hardware wallet or recovery system. It has no coin control,
  fee-bumping workflow, or checksum address format.
- The explorer is a read-only local UI without authentication. Keep its
  default loopback binding unless an independently secured access layer is
  configured.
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
persistent block reload. Wallet tests cover encrypted round trips, wrong
passphrases, tampering, key labels and suites, file overwrite protection,
transaction construction, fee-rate sizing, and zero fees. Node integration
tests cover address summary/UTXO/history pages, mempool reservations, invalid
page limits, and zero-fee transaction relay and mining. Explorer and wallet
CLI tests cover route/input validation, newest-first pagination, confirmation
count semantics, HTML escaping, address parsing, and explicit zero-fee options.
