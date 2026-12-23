use std::{
    collections::HashSet,
    env,
    net::{SocketAddr, ToSocketAddrs},
    path::PathBuf,
    thread,
};

use pq_pow_blockchain::{ConsensusParams, Node, OnionPeerAddress, discovery::PublicDht};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().is_none_or(|arg| arg != "--node") {
        println!("pq-pow-blockchain protocol v3");
        println!("Run a node with:");
        println!(
            "  cargo run -- --node [DATA_DIR] [BIND_ADDR] [PEER_HOST:PORT ...] [--public-dht] [--announce-public] [--socks5 PROXY_ADDR] [--onion-address HOST.onion:PORT]"
        );
        println!(
            "Defaults: data directory `pq-pow-data`, bind address `127.0.0.1:18444`; discovery options are opt-in."
        );
        return Ok(());
    }

    let data_dir = args
        .get(1)
        .map_or_else(|| PathBuf::from("pq-pow-data"), PathBuf::from);
    let bind_address: SocketAddr = args
        .get(2)
        .map_or("127.0.0.1:18444", String::as_str)
        .parse()?;
    let mut public_dht_enabled = false;
    let mut announce_public = false;
    let mut socks5_proxy = None;
    let mut advertised_onion = None;
    let mut seed_args = Vec::new();
    let mut index = 3;
    while index < args.len() {
        match args[index].as_str() {
            "--public-dht" => public_dht_enabled = true,
            "--announce-public" => {
                public_dht_enabled = true;
                announce_public = true;
            }
            "--socks5" => {
                index += 1;
                let proxy = args
                    .get(index)
                    .ok_or("--socks5 requires a proxy socket address")?;
                socks5_proxy = Some(proxy.parse::<SocketAddr>()?);
            }
            "--onion-address" => {
                index += 1;
                let address = args
                    .get(index)
                    .ok_or("--onion-address requires HOST.onion:PORT")?;
                advertised_onion = Some(OnionPeerAddress::parse_seed(address)?);
            }
            option if option.starts_with("--") => {
                return Err(format!("unknown node option {option}").into());
            }
            seed => seed_args.push(seed.to_owned()),
        }
        index += 1;
    }
    if announce_public
        && (bind_address.port() == 0
            || !bind_address.is_ipv4()
            || (!bind_address.ip().is_unspecified() && !Node::is_public_peer_address(bind_address)))
    {
        return Err(
            "--announce-public requires a nonzero port and a public or wildcard IPv4 bind address"
                .into(),
        );
    }
    let mut node = Node::open_default(data_dir, ConsensusParams::default())?;
    if let Some(proxy) = socks5_proxy {
        node.set_socks5_proxy(proxy);
    }
    if let Some(address) = advertised_onion {
        node.set_advertised_onion_peer(address)?;
    }
    let mut peers = node.peer_addresses().to_vec();
    let mut onion_peers = node.onion_peer_addresses().to_vec();
    for seed in seed_args {
        if seed.to_ascii_lowercase().ends_with(".onion")
            || seed.to_ascii_lowercase().contains(".onion:")
        {
            if socks5_proxy.is_none() {
                return Err("onion peers require --socks5 PROXY_ADDR".into());
            }
            let peer = OnionPeerAddress::parse_seed(&seed)?;
            node.add_onion_peer(peer.clone())?;
            onion_peers.push(peer);
        } else {
            let resolved: Vec<SocketAddr> = seed.to_socket_addrs()?.collect();
            if resolved.is_empty() {
                return Err(format!("peer seed {seed} resolved to no addresses").into());
            }
            for peer in resolved {
                node.add_peer(peer)?;
                peers.push(peer);
            }
        }
    }
    if socks5_proxy.is_none() && !onion_peers.is_empty() {
        eprintln!("Saved onion peers skipped; use --socks5 PROXY_ADDR to contact them.");
        onion_peers.clear();
    }
    let public_dht = if public_dht_enabled {
        match PublicDht::new() {
            Ok(dht) => {
                match dht.discover_peers() {
                    Ok(discovered) => peers.extend(
                        discovered
                            .into_iter()
                            .filter(|peer| Node::is_public_peer_address(*peer)),
                    ),
                    Err(error) => eprintln!("Public DHT lookup failed: {error}"),
                }
                Some(dht)
            }
            Err(error) => {
                eprintln!("Public DHT unavailable: {error}");
                None
            }
        }
    } else {
        None
    };
    let mut attempted = HashSet::new();
    let mut attempted_onion = HashSet::new();
    loop {
        if let Some(peer) = peers.pop() {
            if attempted.insert(peer) {
                if let Err(error) = node.discover_from(peer) {
                    eprintln!("Peer discovery failed via {peer}: {error}");
                }
                match node.sync_from(peer) {
                    Ok(count) => println!("Synchronized {count} blocks from {peer}"),
                    Err(error) => eprintln!("Synchronization failed from {peer}: {error}"),
                }
            }
            peers.extend(
                node.peer_addresses()
                    .iter()
                    .copied()
                    .filter(|address| !attempted.contains(address)),
            );
            if socks5_proxy.is_some() {
                onion_peers.extend(
                    node.onion_peer_addresses()
                        .iter()
                        .filter(|address| !attempted_onion.contains(*address))
                        .cloned(),
                );
            }
            continue;
        }
        let Some(peer) = onion_peers.pop() else {
            break;
        };
        if attempted_onion.insert(peer.clone()) {
            if let Err(error) = node.discover_onion_from(peer.clone()) {
                eprintln!("Peer discovery failed via {peer}: {error}");
            }
            match node.sync_onion_from(peer.clone()) {
                Ok(count) => println!("Synchronized {count} blocks from {peer}"),
                Err(error) => eprintln!("Synchronization failed from {peer}: {error}"),
            }
        }
        peers.extend(
            node.peer_addresses()
                .iter()
                .copied()
                .filter(|address| !attempted.contains(address)),
        );
        if socks5_proxy.is_some() {
            onion_peers.extend(
                node.onion_peer_addresses()
                    .iter()
                    .filter(|address| !attempted_onion.contains(*address))
                    .cloned(),
            );
        }
    }
    for failure in node.announce_onion_peer_to_known_peers() {
        eprintln!("Onion peer announcement failed: {failure}");
    }
    if announce_public {
        if let Some(dht) = public_dht {
            let port = bind_address.port();
            thread::spawn(move || dht.announce_periodically(port));
            println!(
                "Announcing this node through the public Mainline DHT; its public IP will be visible."
            );
        } else {
            eprintln!("Public announcement skipped because the DHT could not be started.");
        }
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
