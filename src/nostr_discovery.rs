//! Nostr relay discovery for Tor v3 peer endpoints.
//!
//! Relays store signed discovery events only; blockchain traffic remains on
//! the peer-to-peer protocol.

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use nostr_sdk::prelude::*;
use thiserror::Error;
use tokio::{runtime::Builder, task::JoinSet, time::timeout};

use crate::{block::NETWORK_ID, p2p::OnionPeerAddress};

/// Built-in relays used when Nostr discovery is enabled without an explicit
/// relay override.
pub const DEFAULT_RELAYS: &[&str] = &[
    "wss://relay.damus.io",
    "wss://relay.nostr.band",
    "wss://nostr.wine",
];
const EVENT_KIND: Kind = Kind::Custom(30_078);
const EVENT_IDENTIFIER: &str = "pq-pow-blockchain/onion-peer/v1";
const EVENT_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;
const MAX_FUTURE_EVENT_SKEW_SECS: u64 = 5 * 60;
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_OPERATION_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RELAY_EVENTS: usize = 200;
/// Maximum unique onion endpoints returned by one discovery pass.
pub const MAX_DISCOVERED_ONION_PEERS: usize = 64;
const KEY_FILE_NAME: &str = "nostr-signing-key";

/// Configured relay pool and optional SOCKS5 routing policy.
#[derive(Clone, Debug)]
pub struct NostrDiscovery {
    relays: Vec<String>,
    socks5_proxy: Option<SocketAddr>,
    data_dir: PathBuf,
}

/// Per-relay outcomes and validated onion peer candidates.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NostrDiscoveryReport {
    /// Unique, validated onion endpoints learned from queried relays.
    pub peers: Vec<OnionPeerAddress>,
    /// Relay-specific lookup, connection, and publish errors.
    pub relay_failures: Vec<String>,
    /// Number of relays that acknowledged the local event.
    pub published_relays: usize,
}

impl NostrDiscovery {
    /// Creates a Nostr discovery client with validated and deduplicated relay
    /// URLs. Connections use SOCKS5 only when a proxy is supplied.
    pub fn new(
        relays: impl IntoIterator<Item = String>,
        socks5_proxy: Option<SocketAddr>,
        data_dir: impl Into<PathBuf>,
    ) -> Result<Self, NostrDiscoveryError> {
        let mut unique = HashSet::new();
        let mut validated = Vec::new();
        for relay in relays {
            let parsed = RelayUrl::parse(&relay)
                .map_err(|error| NostrDiscoveryError::InvalidRelay(relay, error.to_string()))?;
            let normalized = parsed.to_string();
            if unique.insert(normalized.clone()) {
                validated.push(normalized);
            }
        }
        if validated.is_empty() {
            return Err(NostrDiscoveryError::NoRelays);
        }
        Ok(Self {
            relays: validated,
            socks5_proxy,
            data_dir: data_dir.into(),
        })
    }

    /// Queries all configured relays and, when configured, publishes this
    /// node's signed onion endpoint.
    pub fn discover_and_publish(
        &self,
        onion_peer: Option<&OnionPeerAddress>,
    ) -> Result<NostrDiscoveryReport, NostrDiscoveryError> {
        let event = if let Some(peer) = onion_peer {
            Some(build_peer_event(
                peer,
                &load_or_create_keys(&self.data_dir)?,
            )?)
        } else {
            None
        };

        let runtime = Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(NostrDiscoveryError::Runtime)?;
        Ok(runtime.block_on(self.run_relays(event)))
    }

    /// Re-publishes the configured onion endpoint once a day so relays can
    /// replace expired records while the node remains online.
    pub fn announce_periodically(self, peer: OnionPeerAddress) -> ! {
        loop {
            thread::sleep(Duration::from_secs(24 * 60 * 60));
            match self.discover_and_publish(Some(&peer)) {
                Ok(report) => {
                    for failure in report.relay_failures {
                        eprintln!("Nostr relay discovery failed: {failure}");
                    }
                    if report.published_relays == 0 {
                        eprintln!("Nostr onion announcement was not acknowledged by any relay.");
                    }
                }
                Err(error) => eprintln!("Nostr onion announcement failed: {error}"),
            }
        }
    }

    async fn run_relays(&self, event: Option<Event>) -> NostrDiscoveryReport {
        let network_tag = network_tag();
        let mut tasks = JoinSet::new();
        for relay in &self.relays {
            let relay = relay.clone();
            let event = event.clone();
            let network_tag = network_tag.clone();
            let proxy = self.socks5_proxy;
            tasks.spawn(async move {
                query_and_publish_relay(&relay, &network_tag, event.as_ref(), proxy).await
            });
        }

        let mut report = NostrDiscoveryReport::default();
        let mut peers = HashSet::new();
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(outcome) => {
                    report.relay_failures.extend(outcome.failures);
                    report.published_relays += usize::from(outcome.published);
                    for peer in outcome.peers {
                        if peers.insert(peer.clone()) {
                            report.peers.push(peer);
                            if report.peers.len() == MAX_DISCOVERED_ONION_PEERS {
                                tasks.abort_all();
                                break;
                            }
                        }
                    }
                }
                Err(error) => report
                    .relay_failures
                    .push(format!("relay task failed: {error}")),
            }
        }
        report
    }
}

struct RelayOutcome {
    peers: Vec<OnionPeerAddress>,
    failures: Vec<String>,
    published: bool,
}

async fn query_and_publish_relay(
    relay_url: &str,
    network: &str,
    event: Option<&Event>,
    socks5_proxy: Option<SocketAddr>,
) -> RelayOutcome {
    let mut outcome = RelayOutcome {
        peers: Vec::new(),
        failures: Vec::new(),
        published: false,
    };
    let client = match socks5_proxy {
        Some(proxy) => Client::builder().proxy(Proxy::all(proxy)).build(),
        None => Client::new(),
    };
    let add_relay = client
        .add_relay(relay_url)
        .connect_timeout(RELAY_CONNECT_TIMEOUT)
        .reconnect(false);
    let add_relay = match socks5_proxy {
        Some(proxy) => add_relay.proxy(Proxy::all(proxy)),
        None => add_relay,
    };
    match timeout(RELAY_CONNECT_TIMEOUT, add_relay.and_connect()).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            outcome
                .failures
                .push(format!("{relay_url}: connect failed: {error}"));
            return outcome;
        }
        Err(_) => {
            outcome
                .failures
                .push(format!("{relay_url}: connection timed out"));
            return outcome;
        }
    }

    let filter = Filter::new()
        .kind(EVENT_KIND)
        .custom_tag(SingleLetterTag::LOWERCASE_T, network)
        .limit(MAX_RELAY_EVENTS);
    match timeout(RELAY_OPERATION_TIMEOUT, client.fetch_events(filter)).await {
        Ok(Ok(events)) => {
            for event in events.iter() {
                if let Some(peer) = validate_peer_event(event, network)
                    && !outcome.peers.contains(&peer)
                {
                    outcome.peers.push(peer);
                }
            }
        }
        Ok(Err(error)) => outcome
            .failures
            .push(format!("{relay_url}: lookup failed: {error}")),
        Err(_) => outcome
            .failures
            .push(format!("{relay_url}: lookup timed out")),
    }

    if let Some(event) = event {
        match timeout(
            RELAY_OPERATION_TIMEOUT,
            client.send_event(event).to([relay_url]),
        )
        .await
        {
            Ok(Ok(output)) if output.failed.is_empty() && !output.success.is_empty() => {
                outcome.published = true;
            }
            Ok(Ok(output)) => outcome.failures.push(format!(
                "{relay_url}: publish was not acknowledged (successes: {}, failures: {})",
                output.success.len(),
                output.failed.len()
            )),
            Ok(Err(error)) => outcome
                .failures
                .push(format!("{relay_url}: publish failed: {error}")),
            Err(_) => outcome
                .failures
                .push(format!("{relay_url}: publish timed out")),
        }
    }
    outcome
}

fn build_peer_event(peer: &OnionPeerAddress, keys: &Keys) -> Result<Event, NostrDiscoveryError> {
    let expiration = Timestamp::now() + EVENT_LIFETIME_SECS;
    EventBuilder::new(EVENT_KIND, peer.to_string())
        .tag(Tag::identifier(EVENT_IDENTIFIER))
        .tag(Tag::hashtag(network_tag()))
        .tag(Tag::expiration(expiration))
        .finalize(keys)
        .map_err(|error| NostrDiscoveryError::Event(error.to_string()))
}

fn validate_peer_event(event: &Event, expected_network: &str) -> Option<OnionPeerAddress> {
    if event.kind != EVENT_KIND || event.verify().is_err() {
        return None;
    }
    let now = Timestamp::now();
    let has_expected_identifier = event
        .tags
        .iter()
        .any(|tag| tag.kind() == "d" && tag.content() == Some(EVENT_IDENTIFIER));
    let is_network_scoped = event
        .tags
        .iter()
        .any(|tag| tag.kind() == "t" && tag.content() == Some(expected_network));
    let timestamp_is_reasonable = event.created_at <= now + MAX_FUTURE_EVENT_SKEW_SECS
        && event.created_at >= now - EVENT_LIFETIME_SECS;
    let is_unexpired = timestamp_is_reasonable
        && event.tags.expiration().is_some_and(|expiration| {
            expiration > now && expiration <= event.created_at + EVENT_LIFETIME_SECS
        });
    if !has_expected_identifier || !is_network_scoped || !is_unexpired {
        return None;
    }
    OnionPeerAddress::parse_seed(&event.content).ok()
}

fn network_tag() -> String {
    NETWORK_ID
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn load_or_create_keys(data_dir: &Path) -> Result<Keys, NostrDiscoveryError> {
    let path = data_dir.join(KEY_FILE_NAME);
    match open_private_key_file(&path) {
        Ok(mut file) => {
            let mut secret = String::new();
            file.read_to_string(&mut secret)?;
            let secret = secret.trim();
            if secret.len() != 64 {
                return Err(NostrDiscoveryError::InvalidKeyFile(path));
            }
            Keys::parse(secret).map_err(|_| NostrDiscoveryError::InvalidKeyFile(path))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let keys = Keys::generate();
            let secret = keys.secret_key().to_secret_hex();
            match create_private_key_file(&path, secret.as_bytes()) {
                Ok(()) => Ok(keys),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    load_or_create_keys(data_dir)
                }
                Err(error) => Err(error.into()),
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn open_private_key_file(path: &Path) -> std::io::Result<File> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Nostr signing key path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    OpenOptions::new().read(true).open(path)
}

fn create_private_key_file(path: &Path, secret: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(secret)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

/// Nostr discovery setup, event signing, and relay errors.
#[derive(Debug, Error)]
pub enum NostrDiscoveryError {
    /// A relay URL was invalid.
    #[error("invalid Nostr relay URL {0}: {1}")]
    InvalidRelay(String, String),
    /// Discovery requires at least one enabled relay.
    #[error("Nostr discovery has no configured relays")]
    NoRelays,
    /// The node's persistent signing key could not be read or written.
    #[error("Nostr signing key I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// The signing key file did not contain a valid key.
    #[error("invalid Nostr signing key file at {0}")]
    InvalidKeyFile(PathBuf),
    /// Nostr event creation or signing failed.
    #[error("failed to create signed Nostr event: {0}")]
    Event(String),
    /// The asynchronous relay runtime could not be created.
    #[error("failed to start Nostr relay runtime: {0}")]
    Runtime(std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> Keys {
        Keys::parse(&"1".repeat(64)).unwrap()
    }

    fn test_peer() -> OnionPeerAddress {
        OnionPeerAddress::parse_seed(&format!("{}.onion:18444", "a".repeat(56))).unwrap()
    }

    fn event_for(network: String, content: String, expiration: Timestamp) -> Event {
        EventBuilder::new(EVENT_KIND, content)
            .tag(Tag::identifier(EVENT_IDENTIFIER))
            .tag(Tag::hashtag(network))
            .tag(Tag::expiration(expiration))
            .finalize(&test_keys())
            .unwrap()
    }

    #[test]
    fn signed_peer_events_are_verified_and_network_scoped() {
        let expected_network = network_tag();
        let event = build_peer_event(&test_peer(), &test_keys()).unwrap();
        assert!(event.verify().is_ok());
        assert_eq!(
            validate_peer_event(&event, &expected_network),
            Some(test_peer())
        );
        assert_eq!(validate_peer_event(&event, "another-chain"), None);
    }

    #[test]
    fn expired_malformed_and_tampered_events_are_rejected() {
        let expired = event_for(network_tag(), test_peer().to_string(), Timestamp::now() - 1);
        assert_eq!(validate_peer_event(&expired, &network_tag()), None);

        let malformed = event_for(
            network_tag(),
            "not-an-onion-address".into(),
            Timestamp::now() + 60,
        );
        assert_eq!(validate_peer_event(&malformed, &network_tag()), None);

        let long_lived = event_for(
            network_tag(),
            test_peer().to_string(),
            Timestamp::now() + EVENT_LIFETIME_SECS + 1,
        );
        assert_eq!(validate_peer_event(&long_lived, &network_tag()), None);

        let mut tampered = build_peer_event(&test_peer(), &test_keys()).unwrap();
        tampered.content = "attacker-controlled.onion:18444".into();
        assert_eq!(validate_peer_event(&tampered, &network_tag()), None);
    }

    #[test]
    fn signing_key_is_persisted_with_private_permissions() {
        let data_dir = std::env::current_dir()
            .unwrap()
            .join(format!(".nostr-key-test-{}", std::process::id()));
        fs::create_dir_all(&data_dir).unwrap();
        let first = load_or_create_keys(&data_dir).unwrap();
        let second = load_or_create_keys(&data_dir).unwrap();
        assert_eq!(first.public_key(), second.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(data_dir.join(KEY_FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn relay_list_rejects_invalid_urls_and_deduplicates() {
        let discovery = NostrDiscovery::new(
            [
                "wss://relay.example".to_owned(),
                "wss://relay.example".to_owned(),
            ],
            None,
            ".",
        )
        .unwrap();
        assert_eq!(discovery.relays, ["wss://relay.example"]);
        assert!(NostrDiscovery::new(["https://relay.example".into()], None, ".").is_err());
    }

    #[tokio::test]
    async fn relay_connections_use_the_configured_socks_proxy() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request_header = [0; 4];
            stream.read_exact(&mut request_header).await.unwrap();
            assert_eq!(request_header, [5, 1, 0, 3]);
            let mut hostname_length = [0; 1];
            stream.read_exact(&mut hostname_length).await.unwrap();
            let mut hostname = vec![0; usize::from(hostname_length[0])];
            stream.read_exact(&mut hostname).await.unwrap();
            assert_eq!(hostname, b"relay.example");
            let mut port = [0; 2];
            stream.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 9);
            stream
                .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });

        let client = Client::new();
        let relay = "ws://relay.example:9";
        let connected = client
            .add_relay(relay)
            .proxy(Proxy::all(proxy_address))
            .connect_timeout(Duration::from_secs(2))
            .and_connect()
            .await
            .unwrap();
        assert!(connected);
        proxy_task.await.unwrap();
    }
}
