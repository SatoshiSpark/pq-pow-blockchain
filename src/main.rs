use std::{
    collections::HashSet,
    env,
    net::{SocketAddr, ToSocketAddrs},
    path::PathBuf,
};

use pq_pow_blockchain::{ConsensusParams, Node};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().is_none_or(|arg| arg != "--node") {
        println!("pq-pow-blockchain protocol v2");
        println!("Run a node with:");
        println!("  cargo run -- --node [DATA_DIR] [BIND_ADDR] [PEER_HOST:PORT ...]");
        println!("Defaults: data directory `pq-pow-data`, bind address `127.0.0.1:18444`.");
        return Ok(());
    }

    let data_dir = args
        .get(1)
        .map_or_else(|| PathBuf::from("pq-pow-data"), PathBuf::from);
    let bind_address: SocketAddr = args
        .get(2)
        .map_or("127.0.0.1:18444", String::as_str)
        .parse()?;
    let mut node = Node::open_default(data_dir, ConsensusParams::default())?;
    let mut peers = Vec::new();
    for seed in args.iter().skip(3) {
        let resolved: Vec<SocketAddr> = seed.to_socket_addrs()?.collect();
        if resolved.is_empty() {
            return Err(format!("peer seed {seed} resolved to no addresses").into());
        }
        for peer in resolved {
            node.add_peer(peer)?;
            peers.push(peer);
        }
    }
    let mut attempted = HashSet::new();
    while let Some(peer) = peers.pop() {
        if !attempted.insert(peer) {
            continue;
        }
        if let Err(error) = node.discover_from(peer) {
            eprintln!("Peer discovery failed via {peer}: {error}");
        }
        match node.sync_from(peer) {
            Ok(count) => println!("Synchronized {count} blocks from {peer}"),
            Err(error) => eprintln!("Synchronization failed from {peer}: {error}"),
        }
        peers.extend(
            node.peer_addresses()
                .iter()
                .copied()
                .filter(|address| !attempted.contains(address)),
        );
    }
    println!("Listening for peers on {bind_address}");
    println!(
        "Tip: {:?}; mempool transactions: {}",
        node.chain().tip(),
        node.mempool_len()
    );
    node.serve(bind_address)?;
    Ok(())
}
