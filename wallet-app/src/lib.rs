use std::{
    net::{SocketAddr, ToSocketAddrs},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};

use directories::ProjectDirs;
use pq_pow_blockchain::{
    Address, AddressActivity, AddressUtxo, FeePolicy, MAX_ADDRESS_PAGE_SIZE, MinerEvent,
    NETWORK_ID, P2pClient, P2pMessage, RandomXMode, SignatureSuite, Wallet, WeightedPayoutProvider,
    format_coin_amount, parse_coin_amount, run_miner_with_shutdown,
};
use slint::{ModelRc, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

slint::include_modules!();

const DEFAULT_NODE: &str = "127.0.0.1:18444";
const HISTORY_LIMIT: usize = 20;

enum Command {
    Create {
        path: PathBuf,
        node: String,
        passphrase: Zeroizing<String>,
    },
    Unlock {
        path: PathBuf,
        node: String,
        passphrase: Zeroizing<String>,
    },
    Refresh,
    Send {
        recipient: String,
        amount: String,
        fee_rate: String,
    },
    StartMining,
    StopMining,
    Lock,
}

enum UiMessage {
    WalletOpened {
        addresses: Vec<String>,
        receive_address: String,
    },
    WalletLocked,
    Dashboard {
        confirmed: String,
        available: String,
        history: Vec<String>,
        status: String,
    },
    MiningStatus {
        running: bool,
        status: String,
    },
    Status(String),
}

struct WalletSession {
    wallet: Wallet,
    node: String,
}

struct MiningProcess {
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MiningProcess {
    fn stop_and_join(&mut self) -> Result<(), String> {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| "mining worker thread panicked".to_string())?;
        }
        Ok(())
    }
}

impl Drop for MiningProcess {
    fn drop(&mut self) {
        if let Err(error) = self.stop_and_join() {
            eprintln!("{error}");
        }
    }
}

pub fn default_wallet_path() -> PathBuf {
    ProjectDirs::from("org", "SatoshiSpark", "PQ PoW Wallet")
        .map(|dirs| dirs.data_local_dir().join("wallet.json"))
        .unwrap_or_else(|| PathBuf::from("pq-wallet.json"))
}

pub fn run(default_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let window = WalletWindow::new()?;
    window.set_wallet_path(default_path.display().to_string().into());
    window.set_node_address(DEFAULT_NODE.into());

    let (command_tx, command_rx) = mpsc::channel();
    let (message_tx, message_rx) = mpsc::channel();
    spawn_wallet_worker(command_rx, message_tx)?;
    let _timer = connect_ui(&window, command_tx, message_rx);
    window.run()?;
    Ok(())
}

fn spawn_wallet_worker(
    commands: Receiver<Command>,
    messages: Sender<UiMessage>,
) -> Result<(), std::io::Error> {
    thread::Builder::new()
        .name("wallet-worker".into())
        .spawn(move || {
            let mut session: Option<WalletSession> = None;
            let mut mining: Option<MiningProcess> = None;
            while let Ok(command) = commands.recv() {
                match command {
                    Command::Create {
                        path,
                        node,
                        passphrase,
                    } => {
                        let result =
                            Wallet::create(&path, &passphrase, SignatureSuite::MlDsa44, "primary")
                                .map_err(|error| error.to_string());
                        match result {
                            Ok(wallet) => {
                                announce_wallet(&wallet, &messages);
                                session = Some(WalletSession { wallet, node });
                                if let Some(session) = session.as_ref() {
                                    refresh_session(session, &messages, None);
                                }
                            }
                            Err(error) => send_status(&messages, error),
                        }
                    }
                    Command::Unlock {
                        path,
                        node,
                        passphrase,
                    } => match Wallet::open(&path, &passphrase) {
                        Ok(wallet) => {
                            announce_wallet(&wallet, &messages);
                            session = Some(WalletSession { wallet, node });
                            if let Some(session) = session.as_ref() {
                                refresh_session(session, &messages, None);
                            }
                        }
                        Err(error) => send_status(&messages, error.to_string()),
                    },
                    Command::Refresh => match session.as_ref() {
                        Some(session) => refresh_session(session, &messages, None),
                        None => send_status(&messages, "Unlock a wallet first.".into()),
                    },
                    Command::Send {
                        recipient,
                        amount,
                        fee_rate,
                    } => match session.as_ref() {
                        Some(session) => {
                            send_payment(session, &recipient, &amount, &fee_rate, &messages)
                        }
                        None => send_status(&messages, "Unlock a wallet first.".into()),
                    },
                    Command::StartMining => match session.as_ref() {
                        Some(session) => start_mining(session, &messages, &mut mining),
                        None => send_status(&messages, "Unlock a wallet first.".into()),
                    },
                    Command::StopMining => {
                        if let Some(mut process) = mining.take() {
                            if let Err(error) = process.stop_and_join() {
                                send_status(&messages, error);
                            }
                        }
                        let _ = messages.send(UiMessage::MiningStatus {
                            running: false,
                            status: "Mining stopped.".into(),
                        });
                    }
                    Command::Lock => {
                        if let Some(mut process) = mining.take() {
                            if let Err(error) = process.stop_and_join() {
                                send_status(&messages, error);
                            }
                        }
                        session = None;
                        let _ = messages.send(UiMessage::WalletLocked);
                    }
                }
            }
        })
        .map(|_| ())
}

fn connect_ui(
    window: &WalletWindow,
    commands: Sender<Command>,
    messages: Receiver<UiMessage>,
) -> Timer {
    let weak = window.as_weak();
    let create_commands = commands.clone();
    window.on_create_wallet(move |path, node, passphrase, confirmation| {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let passphrase = Zeroizing::new(passphrase.to_string());
        let confirmation = Zeroizing::new(confirmation.to_string());
        window.set_passphrase("".into());
        window.set_confirm_passphrase("".into());
        if passphrase.is_empty() || *passphrase != *confirmation {
            window.set_status("Passphrases must match and cannot be empty.".into());
            return;
        }
        window.set_busy(true);
        window.set_status("Creating encrypted wallet...".into());
        let command = Command::Create {
            path: PathBuf::from(path.as_str()),
            node: node.to_string(),
            passphrase,
        };
        if create_commands.send(command).is_err() {
            set_error(&window, "Wallet worker is unavailable.");
        }
    });

    let weak = window.as_weak();
    let unlock_commands = commands.clone();
    window.on_unlock_wallet(move |path, node, passphrase| {
        let Some(window) = weak.upgrade() else {
            return;
        };
        let passphrase = Zeroizing::new(passphrase.to_string());
        window.set_passphrase("".into());
        window.set_confirm_passphrase("".into());
        if passphrase.is_empty() {
            window.set_status("Enter your wallet passphrase.".into());
            return;
        }
        window.set_busy(true);
        window.set_status("Unlocking wallet...".into());
        let command = Command::Unlock {
            path: PathBuf::from(path.as_str()),
            node: node.to_string(),
            passphrase,
        };
        if unlock_commands.send(command).is_err() {
            set_error(&window, "Wallet worker is unavailable.");
        }
    });

    let weak = window.as_weak();
    let refresh_commands = commands.clone();
    window.on_refresh(move || {
        if let Some(window) = weak.upgrade() {
            window.set_busy(true);
            window.set_status("Refreshing from node...".into());
            if refresh_commands.send(Command::Refresh).is_err() {
                set_error(&window, "Wallet worker is unavailable.");
            }
        }
    });

    let weak = window.as_weak();
    let send_commands = commands.clone();
    window.on_send_payment(move |recipient, amount, fee_rate| {
        if let Some(window) = weak.upgrade() {
            window.set_busy(true);
            window.set_status("Preparing and submitting transaction...".into());
            if send_commands
                .send(Command::Send {
                    recipient: recipient.to_string(),
                    amount: amount.to_string(),
                    fee_rate: fee_rate.to_string(),
                })
                .is_err()
            {
                set_error(&window, "Wallet worker is unavailable.");
            }
        }
    });

    let weak = window.as_weak();
    let start_mining_commands = commands.clone();
    window.on_start_mining(move || {
        if let Some(window) = weak.upgrade() {
            window.set_mining_status("Connecting to node and preparing miner...".into());
            if start_mining_commands.send(Command::StartMining).is_err() {
                window.set_mining_status("Wallet worker is unavailable.".into());
            }
        }
    });

    let weak = window.as_weak();
    let stop_mining_commands = commands.clone();
    window.on_stop_mining(move || {
        if let Some(window) = weak.upgrade() {
            window.set_mining_status("Stopping miner...".into());
            if stop_mining_commands.send(Command::StopMining).is_err() {
                window.set_mining_status("Wallet worker is unavailable.".into());
            }
        }
    });

    let weak = window.as_weak();
    window.on_lock_wallet(move || {
        if let Some(window) = weak.upgrade() {
            window.set_busy(true);
            if commands.send(Command::Lock).is_err() {
                set_error(&window, "Wallet worker is unavailable.");
            }
        }
    });

    let weak = window.as_weak();
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        while let Ok(message) = messages.try_recv() {
            let Some(window) = weak.upgrade() else {
                return;
            };
            match message {
                UiMessage::WalletOpened {
                    addresses,
                    receive_address,
                } => {
                    window.set_wallet_open(true);
                    window.set_addresses(ModelRc::new(VecModel::from(
                        addresses.into_iter().map(Into::into).collect::<Vec<_>>(),
                    )));
                    window.set_receive_address(receive_address.into());
                }
                UiMessage::WalletLocked => {
                    window.set_wallet_open(false);
                    window.set_addresses(ModelRc::default());
                    window.set_history(ModelRc::default());
                    window.set_receive_address("".into());
                    window.set_confirmed_balance("—".into());
                    window.set_available_balance("—".into());
                    window.set_mining_running(false);
                    window.set_mining_status("Mining is stopped.".into());
                    window.set_status("Wallet locked.".into());
                    window.set_busy(false);
                }
                UiMessage::Dashboard {
                    confirmed,
                    available,
                    history,
                    status,
                } => {
                    window.set_confirmed_balance(confirmed.into());
                    window.set_available_balance(available.into());
                    window.set_history(ModelRc::new(VecModel::from(
                        history.into_iter().map(Into::into).collect::<Vec<_>>(),
                    )));
                    window.set_status(status.into());
                    window.set_busy(false);
                }
                UiMessage::MiningStatus { running, status } => {
                    window.set_mining_running(running);
                    window.set_mining_status(status.into());
                }
                UiMessage::Status(status) => {
                    window.set_status(status.into());
                    window.set_busy(false);
                }
            }
        }
    });

    window.set_status("Create a wallet or unlock an existing one.".into());
    timer
}

fn set_error(window: &WalletWindow, message: &str) {
    window.set_status(message.into());
    window.set_busy(false);
}

fn announce_wallet(wallet: &Wallet, messages: &Sender<UiMessage>) {
    let entries: Vec<_> = wallet
        .entries()
        .map(|(label, key)| format!("{label}: {}", format_address(key.address())))
        .collect();
    let receive_address = wallet
        .entries()
        .next()
        .map(|(_, key)| format_address(key.address()))
        .unwrap_or_default();
    let _ = messages.send(UiMessage::WalletOpened {
        addresses: entries,
        receive_address,
    });
}

fn refresh_session(
    session: &WalletSession,
    messages: &Sender<UiMessage>,
    completion_status: Option<String>,
) {
    match load_dashboard(session) {
        Ok(dashboard) => {
            let _ = messages.send(UiMessage::Dashboard {
                confirmed: format_coin_amount(dashboard.confirmed),
                available: format_coin_amount(dashboard.available),
                history: dashboard.history,
                status: completion_status
                    .unwrap_or_else(|| "Connected to the selected node.".into()),
            });
        }
        Err(error) => {
            let status = completion_status.map_or_else(
                || format!("Wallet is open, but refresh failed: {error}"),
                |status| format!("{status} Balance refresh failed: {error}"),
            );
            send_status(messages, status);
        }
    }
}

fn start_mining(
    session: &WalletSession,
    messages: &Sender<UiMessage>,
    process: &mut Option<MiningProcess>,
) {
    if process.as_ref().is_some_and(|process| {
        process
            .handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }) {
        let _ = messages.send(UiMessage::MiningStatus {
            running: true,
            status: "Solo miner is already running.".into(),
        });
        return;
    }
    if let Some(mut finished) = process.take()
        && let Err(error) = finished.stop_and_join()
    {
        send_status(messages, error);
    }

    let result = (|| {
        let node = resolve_node(&session.node)?;
        let payout_address = session
            .wallet
            .entries()
            .next()
            .map(|(_, key)| key.address())
            .ok_or_else(|| "wallet contains no payout address".to_string())?;
        let payout = WeightedPayoutProvider::new(vec![(payout_address, 1)])
            .map_err(|error| error.to_string())?;
        Ok::<_, String>((node, payout))
    })();

    let (node, payout) = match result {
        Ok(configuration) => configuration,
        Err(error) => {
            let _ = messages.send(UiMessage::MiningStatus {
                running: false,
                status: format!("Could not start miner: {error}"),
            });
            return;
        }
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    let worker_shutdown = Arc::clone(&shutdown);
    let worker_messages = messages.clone();
    let _ = messages.send(UiMessage::MiningStatus {
        running: true,
        status: format!("Connecting to {node}..."),
    });
    match thread::Builder::new()
        .name("wallet-miner".into())
        .spawn(move || {
            let result = run_miner_with_shutdown(
                node,
                &payout,
                1,
                RandomXMode::Light,
                Duration::from_secs(2),
                worker_shutdown,
                |event| {
                    let (running, status) = match event {
                        MinerEvent::Started { height } => (
                            true,
                            format!("Mining block height {height} (1 CPU worker)."),
                        ),
                        MinerEvent::BlockAccepted { id, is_best_chain } => (
                            true,
                            format!(
                                "Node accepted block {} (best chain: {is_best_chain}).",
                                encode_hex(&id)
                            ),
                        ),
                        MinerEvent::BlockRejected { reason } => {
                            (true, format!("Block submission: {reason}"))
                        }
                        MinerEvent::Stopped => (false, "Mining stopped.".into()),
                    };
                    let _ = worker_messages.send(UiMessage::MiningStatus { running, status });
                },
            );
            if let Err(error) = result {
                let _ = worker_messages.send(UiMessage::MiningStatus {
                    running: false,
                    status: format!("Mining stopped: {error}"),
                });
            }
        }) {
        Ok(handle) => {
            *process = Some(MiningProcess {
                shutdown,
                handle: Some(handle),
            })
        }
        Err(error) => {
            let _ = messages.send(UiMessage::MiningStatus {
                running: false,
                status: format!("Could not start miner thread: {error}"),
            });
        }
    }
}

struct Dashboard {
    confirmed: u128,
    available: u128,
    history: Vec<String>,
}

fn load_dashboard(session: &WalletSession) -> Result<Dashboard, String> {
    let client = connect_node(&session.node)?;
    let mut confirmed = 0u128;
    let mut available = 0u128;
    let mut history = Vec::new();

    for (_, key) in session.wallet.entries() {
        let address = key.address();
        match client
            .get_address_summary(address)
            .map_err(|error| error.to_string())?
        {
            P2pMessage::AddressSummaryData { summary } => {
                confirmed = confirmed
                    .checked_add(summary.confirmed_balance)
                    .ok_or_else(|| "confirmed balance overflow".to_string())?;
                available = available
                    .checked_add(summary.available_balance)
                    .ok_or_else(|| "available balance overflow".to_string())?;
            }
            P2pMessage::Rejected { reason } => {
                return Err(format!("node rejected balance query: {reason}"));
            }
            other => return Err(format!("unexpected response from node: {other:?}")),
        }
        history.extend(get_address_history(&client, address)?);
    }

    history.sort_by_key(|activity| std::cmp::Reverse(activity.height));
    history.truncate(HISTORY_LIMIT);
    Ok(Dashboard {
        confirmed,
        available,
        history: history.iter().map(format_activity).collect(),
    })
}

fn send_payment(
    session: &WalletSession,
    recipient: &str,
    amount: &str,
    fee_rate: &str,
    messages: &Sender<UiMessage>,
) {
    let result = (|| {
        let recipient = parse_address(recipient)?;
        let amount = parse_coin_amount(amount).map_err(|error| error.to_string())?;
        let fee_rate = fee_rate.parse::<u128>().map_err(|_| {
            "fee rate must be a non-negative integer in atomic units per byte".to_string()
        })?;
        let client = connect_node(&session.node)?;
        let mut utxos = Vec::new();
        for (_, key) in session.wallet.entries() {
            utxos.extend(get_address_utxos(&client, key.address())?);
        }
        let payment = session
            .wallet
            .build_payment(&utxos, recipient, amount, FeePolicy::RatePerByte(fee_rate))
            .map_err(|error| error.to_string())?;
        let txid = payment
            .transaction
            .txid()
            .map_err(|error| error.to_string())?;
        match client
            .send_transaction(payment.transaction)
            .map_err(|error| error.to_string())?
        {
            P2pMessage::Accepted {
                object,
                id,
                relay_failures,
                ..
            } if object == "transaction" && id == txid => {
                let mut status = format!(
                    "Transaction accepted. Fee: {} coins ({} atomic units). ID: {}",
                    format_coin_amount(payment.fee),
                    payment.fee,
                    encode_hex(&txid)
                );
                if !relay_failures.is_empty() {
                    status.push_str(&format!(" Relay warnings: {}", relay_failures.join("; ")));
                }
                Ok(status)
            }
            P2pMessage::Rejected { reason } => Err(format!("node rejected transaction: {reason}")),
            other => Err(format!("unexpected response from node: {other:?}")),
        }
    })();

    match result {
        Ok(status) => refresh_session(session, messages, Some(status)),
        Err(error) => send_status(messages, error),
    }
}

fn connect_node(value: &str) -> Result<P2pClient, String> {
    let address = resolve_node(value)?;
    let client = P2pClient::new(address);
    match client.get_tip().map_err(|error| error.to_string())? {
        P2pMessage::Tip { network_id, .. } if network_id == *NETWORK_ID => Ok(client),
        P2pMessage::Tip { .. } => Err("node reports a different network ID".into()),
        other => Err(format!("unexpected response from node: {other:?}")),
    }
}

fn resolve_node(value: &str) -> Result<SocketAddr, String> {
    value
        .to_socket_addrs()
        .map_err(|error| format!("invalid node address: {error}"))?
        .next()
        .ok_or_else(|| format!("node address {value:?} resolved to no endpoints"))
}

fn get_address_utxos(client: &P2pClient, address: Address) -> Result<Vec<AddressUtxo>, String> {
    let mut utxos = Vec::new();
    let mut offset = 0u64;
    loop {
        match client
            .get_address_utxos(address, offset, MAX_ADDRESS_PAGE_SIZE)
            .map_err(|error| error.to_string())?
        {
            P2pMessage::AddressUtxosData {
                total,
                utxos: page,
                offset: response_offset,
                ..
            } if response_offset == offset => {
                let received = u64::try_from(page.len())
                    .map_err(|_| "UTXO page length overflow".to_string())?;
                utxos.extend(page);
                offset = offset
                    .checked_add(received)
                    .ok_or_else(|| "UTXO pagination offset overflow".to_string())?;
                if offset >= total || received == 0 {
                    return Ok(utxos);
                }
            }
            P2pMessage::Rejected { reason } => {
                return Err(format!("node rejected UTXO query: {reason}"));
            }
            other => return Err(format!("unexpected response from node: {other:?}")),
        }
    }
}

fn get_address_history(
    client: &P2pClient,
    address: Address,
) -> Result<Vec<AddressActivity>, String> {
    match client
        .get_address_history(address, 0, MAX_ADDRESS_PAGE_SIZE)
        .map_err(|error| error.to_string())?
    {
        P2pMessage::AddressHistoryData { entries, .. } => {
            Ok(entries.into_iter().take(HISTORY_LIMIT).collect())
        }
        P2pMessage::Rejected { reason } => Err(format!("node rejected history query: {reason}")),
        other => Err(format!("unexpected response from node: {other:?}")),
    }
}

fn parse_address(value: &str) -> Result<Address, String> {
    let (suite, hash) = value
        .trim()
        .split_once(':')
        .ok_or_else(|| "recipient must be SUITE_ID:64_HEX_CHARACTERS".to_string())?;
    if hash.contains(':') || hash.len() != 64 {
        return Err("recipient must be SUITE_ID:64_HEX_CHARACTERS".into());
    }
    let suite_id = suite
        .parse::<u8>()
        .map_err(|_| "recipient signature suite is invalid".to_string())?;
    let suite = SignatureSuite::from_wire_id(suite_id)
        .filter(|suite| suite.is_standardized())
        .ok_or_else(|| "recipient signature suite is unsupported".to_string())?;
    let mut public_key_hash = [0; 32];
    for (index, pair) in hash.as_bytes().chunks_exact(2).enumerate() {
        public_key_hash[index] = (hex_nibble(pair[0])
            .ok_or_else(|| "recipient hash is not hexadecimal".to_string())?
            << 4)
            | hex_nibble(pair[1]).ok_or_else(|| "recipient hash is not hexadecimal".to_string())?;
    }
    Ok(Address {
        suite,
        public_key_hash,
    })
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn format_address(address: Address) -> String {
    format!(
        "{}:{}",
        address.suite.wire_id(),
        encode_hex(&address.public_key_hash)
    )
}

fn format_activity(activity: &AddressActivity) -> String {
    let kind = if activity.coinbase {
        "coinbase"
    } else {
        "transaction"
    };
    format!(
        "Height {} - {kind} {} - received {} - spent {}",
        activity.height,
        encode_hex(&activity.txid),
        format_coin_amount(activity.received),
        format_coin_amount(activity.spent)
    )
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

fn send_status(messages: &Sender<UiMessage>, status: String) {
    let _ = messages.send(UiMessage::Status(status));
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub fn android_main(app: slint::android::AndroidApp) {
    let Some(data_dir) = app.internal_data_path() else {
        eprintln!("Android did not provide a private app data directory.");
        return;
    };
    if let Err(error) = slint::android::init(app) {
        eprintln!("Android UI initialization failed: {error}");
        return;
    }
    if let Err(error) = run(data_dir.join("wallet.json")) {
        eprintln!("Wallet app failed: {error}");
    }
}
