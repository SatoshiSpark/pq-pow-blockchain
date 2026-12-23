use std::{
    collections::HashSet,
    env,
    net::{SocketAddr, ToSocketAddrs},
    path::PathBuf,
    thread,
};

use pq_pow_blockchain::{
    ConsensusParams, Node, OnionPeerAddress,
    nostr_discovery::{DEFAULT_RELAYS, NostrDiscovery},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().is_none_or(|arg| arg != "--node") {
        println!("pq-pow-blockchain protocol v3");
        println!("Run a node with:");
        println!(
            "  cargo run -- --node [DATA_DIR] [BIND_ADDR] [PEER_IP:PORT|HOST.onion:PORT ...] [--socks5 PROXY_ADDR] [--allow-clearnet|--clearnet-only] [--no-nostr] [--nostr-relay URL] [--nostr-no-default-relays] [--nostr-remove-relay URL] [--onion-address HOST.onion:PORT]"
        );
        println!(
            "Defaults: data directory `pq-pow-data`, bind address `127.0.0.1:18444`, Tor SOCKS `127.0.0.1:9050`, Nostr discovery enabled."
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
    let mut socks5_proxy = Some("127.0.0.1:9050".parse::<SocketAddr>()?);
    let mut socks5_explicit = false;
    let mut allow_clearnet = false;
    let mut clearnet_only = false;
    let mut advertised_onion = None;
    let mut nostr_enabled = true;
    let mut nostr_defaults_enabled = true;
    let mut nostr_relays = Vec::new();
    let mut removed_nostr_relays = Vec::new();
    let mut seed_args = Vec::new();
    let mut index = 3;
    while index < args.len() {
        match args[index].as_str() {
            "--socks5" => {
                index += 1;
                let proxy = args
                    .get(index)
                    .ok_or("--socks5 requires a proxy socket address")?;
                socks5_proxy = Some(proxy.parse::<SocketAddr>()?);
                socks5_explicit = true;
            }
            "--onion-address" => {
                index += 1;
                let address = args
                    .get(index)
                    .ok_or("--onion-address requires HOST.onion:PORT")?;
                advertised_onion = Some(OnionPeerAddress::parse_seed(address)?);
            }
            "--allow-clearnet" => allow_clearnet = true,
            "--clearnet-only" => clearnet_only = true,
            "--no-nostr" => nostr_enabled = false,
            "--nostr-relay" => {
                index += 1;
                nostr_relays.push(
                    args.get(index)
                        .ok_or("--nostr-relay requires a relay URL")?
                        .clone(),
                );
            }
            "--nostr-no-default-relays" => nostr_defaults_enabled = false,
            "--nostr-remove-relay" => {
                index += 1;
                removed_nostr_relays.push(
                    args.get(index)
                        .ok_or("--nostr-remove-relay requires a relay URL")?
                        .clone(),
                );
            }
            option if option.starts_with("--") => {
                return Err(format!("unknown node option {option}").into());
            }
            seed => seed_args.push(seed.to_owned()),
        }
        index += 1;
    }
    if allow_clearnet && clearnet_only {
        return Err("--allow-clearnet and --clearnet-only cannot be combined".into());
    }
    if clearnet_only {
        if socks5_explicit {
            return Err("--socks5 cannot be combined with --clearnet-only".into());
        }
        socks5_proxy = None;
    }
    let mut node = Node::open_default(data_dir.clone(), ConsensusParams::default())?;
    if let Some(proxy) = socks5_proxy {
        node.set_socks5_proxy(proxy);
    }
    node.set_allow_clearnet_peer_connections(allow_clearnet || clearnet_only);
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
                return Err("onion peers require Tor SOCKS; do not use --clearnet-only".into());
            }
            let peer = OnionPeerAddress::parse_seed(&seed)?;
            node.add_onion_peer(peer.clone())?;
            onion_peers.push(peer);
        } else {
            let resolved: Vec<SocketAddr> = match seed.parse::<SocketAddr>() {
                Ok(address) => vec![address],
                Err(_) if allow_clearnet || clearnet_only => seed.to_socket_addrs()?.collect(),
                Err(_) => {
                    return Err(format!(
                        "hostname peer seeds are disabled in Tor-only mode to avoid local DNS resolution; --allow-clearnet or --clearnet-only permits local DNS resolution: {seed}"
                    )
                    .into());
                }
            };
            if resolved.is_empty() {
                return Err(format!("peer seed {seed} resolved to no addresses").into());
            }
            for peer in resolved {
                node.add_peer(peer)?;
                peers.push(peer);
            }
        }
    }
    let nostr_discovery = if nostr_enabled {
        let mut relays = if nostr_defaults_enabled {
            DEFAULT_RELAYS
                .iter()
                .map(|relay| (*relay).to_owned())
                .collect()
        } else {
            Vec::new()
        };
        relays.extend(nostr_relays);
        for removed in removed_nostr_relays {
            let before = relays.len();
            relays.retain(|relay| relay.trim_end_matches('/') != removed.trim_end_matches('/'));
            if before == relays.len() {
                eprintln!("Requested Nostr relay removal did not match a default relay: {removed}");
            }
        }
        let discovery = NostrDiscovery::new(relays, socks5_proxy, &data_dir)?;
        let report = discovery.discover_and_publish(node.advertised_onion_peer())?;
        for failure in &report.relay_failures {
            eprintln!("Nostr discovery failed: {failure}");
        }
        if report.published_relays == 0 && node.advertised_onion_peer().is_some() {
            eprintln!("Nostr onion announcement was not acknowledged by any configured relay.");
        }
        if socks5_proxy.is_some() {
            for peer in report.peers {
                match node.add_onion_peer(peer.clone()) {
                    Ok(()) => onion_peers.push(peer),
                    Err(error) => eprintln!("Could not cache Nostr onion peer {peer}: {error}"),
                }
            }
        } else if !report.peers.is_empty() {
            eprintln!(
                "Nostr found {} onion peer(s); use --socks5 PROXY_ADDR to connect to them.",
                report.peers.len()
            );
        }
        Some(discovery)
    } else {
        None
    };
    if socks5_proxy.is_none() && !onion_peers.is_empty() {
        eprintln!("Saved onion peers skipped; use --socks5 PROXY_ADDR to contact them.");
        onion_peers.clear();
    }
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
    if let Some(discovery) = nostr_discovery
        && let Some(peer) = node.advertised_onion_peer().cloned()
    {
        thread::spawn(move || discovery.announce_periodically(peer));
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
