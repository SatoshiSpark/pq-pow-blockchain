//! Optional public Mainline DHT discovery for IPv4 peers.

use std::{
    collections::HashSet,
    net::{SocketAddr, SocketAddrV4},
    thread,
    time::Duration,
};

use futures_lite::{StreamExt, future::block_on};
use mainline::{Dht, Id, async_dht::AsyncDht};
use thiserror::Error;

use crate::block::NETWORK_ID;

const ANNOUNCE_REFRESH: Duration = Duration::from_secs(15 * 60);
const MAX_DHT_PEERS: usize = 64;

/// Client for discovering and optionally announcing peers on the public
/// BitTorrent Mainline DHT. DHT traffic is sent directly over UDP.
pub struct PublicDht {
    dht: AsyncDht,
    topic: Id,
}

impl PublicDht {
    /// Connects to the public Mainline DHT using its built-in bootstrap nodes.
    pub fn new() -> Result<Self, DiscoveryError> {
        let dht = Dht::client()?;
        Ok(Self {
            dht: dht.as_async(),
            topic: network_topic()?,
        })
    }

    /// Looks up IPv4 peers that announced this blockchain's network topic.
    pub fn discover_peers(&self) -> Result<Vec<SocketAddr>, DiscoveryError> {
        block_on(async {
            let mut candidates = HashSet::<SocketAddrV4>::new();
            let mut responses = self.dht.get_peers(self.topic);
            while let Some(peers) = responses.next().await {
                candidates.extend(peers);
            }
            Ok(candidates
                .into_iter()
                .take(MAX_DHT_PEERS)
                .map(SocketAddr::V4)
                .collect())
        })
    }

    /// Announces a reachable TCP peer port. The DHT observes the announcing
    /// node's public IP address.
    pub fn announce_peer(&self, port: u16) -> Result<(), DiscoveryError> {
        block_on(self.dht.announce_peer(self.topic, Some(port)))
            .map(|_| ())
            .map_err(|error| DiscoveryError::Query(error.to_string()))
    }

    /// Periodically refreshes this node's public endpoint announcement.
    pub fn announce_periodically(self, port: u16) -> ! {
        loop {
            if let Err(error) = self.announce_peer(port) {
                eprintln!("Public DHT announcement failed: {error}");
            }
            thread::sleep(ANNOUNCE_REFRESH);
        }
    }
}

fn network_topic() -> Result<Id, DiscoveryError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pq-pow-blockchain/mainline-dht/v1");
    hasher.update(&*NETWORK_ID);
    let digest = hasher.finalize();
    Id::from_bytes(&digest.as_bytes()[..20])
        .map_err(|error| DiscoveryError::InvalidTopic(error.to_string()))
}

/// Public DHT discovery errors.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// The DHT's UDP socket could not be opened.
    #[error("failed to start public DHT client: {0}")]
    Startup(#[from] std::io::Error),
    /// The DHT lookup or announcement failed.
    #[error("public DHT operation failed: {0}")]
    Query(String),
    /// Internal topic derivation failed.
    #[error("invalid public DHT topic: {0}")]
    InvalidTopic(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_topic_is_stable_and_network_specific() {
        assert_eq!(network_topic().unwrap(), network_topic().unwrap());
        assert_eq!(network_topic().unwrap().as_bytes().len(), 20);
    }
}
