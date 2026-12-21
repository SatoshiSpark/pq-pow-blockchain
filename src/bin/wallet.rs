use std::{
    collections::HashMap,
    env,
    net::{SocketAddr, ToSocketAddrs},
    path::PathBuf,
};

use pq_pow_blockchain::{
    Address, AddressActivity, AddressUtxo, FeePolicy, MAX_ADDRESS_PAGE_SIZE, NETWORK_ID, P2pClient,
    P2pMessage, SignatureSuite, Wallet, format_coin_amount, parse_coin_amount,
};
use zeroize::Zeroizing;

const DEFAULT_WALLET_PATH: &str = "pq-wallet.json";
const DEFAULT_NODE: &str = "127.0.0.1:18444";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        print_usage();
        return Ok(());
    };
    if command == "--help" || command == "-h" || command == "help" {
        print_usage();
        return Ok(());
    }

    let options = parse_options(args)?;
    let wallet_path = PathBuf::from(
        options
            .get("--wallet")
            .map_or(DEFAULT_WALLET_PATH, String::as_str),
    );

    match command.as_str() {
        "init" => {
            reject_unknown(&options, &["--wallet", "--suite", "--label"])?;
            let suite = parse_suite(options.get("--suite").map_or("32", String::as_str))?;
            let label = options
                .get("--label")
                .map_or("primary", String::as_str)
                .to_owned();
            let passphrase = read_new_passphrase()?;
            let wallet = Wallet::create(&wallet_path, &passphrase, suite, label)?;
            println!("Created encrypted wallet at {}", wallet_path.display());
            print_addresses(&wallet);
        }
        "list" => {
            reject_unknown(&options, &["--wallet"])?;
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = Wallet::open(&wallet_path, &passphrase)?;
            print_addresses(&wallet);
        }
        "new-address" => {
            reject_unknown(&options, &["--wallet", "--suite", "--label"])?;
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let mut wallet = Wallet::open(&wallet_path, &passphrase)?;
            let suite = parse_suite(options.get("--suite").map_or("32", String::as_str))?;
            let default_label = format!("key-{}", wallet.entries().count() + 1);
            let label = options
                .get("--label")
                .map_or(default_label.as_str(), String::as_str)
                .to_owned();
            let address = wallet.add_key(&passphrase, suite, label.clone())?;
            println!("{label}: {}", format_address(address));
        }
        "change-passphrase" => {
            reject_unknown(&options, &["--wallet"])?;
            let old_passphrase = read_passphrase("Current wallet passphrase: ")?;
            let wallet = Wallet::open(&wallet_path, &old_passphrase)?;
            let new_passphrase = read_new_passphrase()?;
            wallet.change_passphrase(&old_passphrase, &new_passphrase)?;
            println!("Wallet passphrase changed.");
        }
        "balance" => {
            reject_unknown(&options, &["--wallet", "--node"])?;
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = Wallet::open(&wallet_path, &passphrase)?;
            let client = connect_node(options.get("--node"))?;
            for (label, keypair) in wallet.entries() {
                match client.get_address_summary(keypair.address())? {
                    P2pMessage::AddressSummaryData { summary } => {
                        println!(
                            "{label} {}: confirmed {}, available {} ({} spendable outputs)",
                            format_address(summary.address),
                            format_coin_amount(summary.confirmed_balance),
                            format_coin_amount(summary.available_balance),
                            summary.available_utxo_count
                        );
                    }
                    P2pMessage::Rejected { reason } => {
                        return Err(format!("node rejected balance query: {reason}").into());
                    }
                    other => return Err(unexpected_response(other).into()),
                }
            }
        }
        "history" => {
            reject_unknown(&options, &["--wallet", "--node", "--limit"])?;
            let limit = parse_limit(options.get("--limit").map_or("100", String::as_str))?;
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = Wallet::open(&wallet_path, &passphrase)?;
            let client = connect_node(options.get("--node"))?;
            for (label, keypair) in wallet.entries() {
                let entries = get_address_history(&client, keypair.address(), limit)?;
                println!("{label} {}:", format_address(keypair.address()));
                if entries.is_empty() {
                    println!("  no confirmed activity");
                }
                for activity in entries {
                    print_activity(&activity);
                }
            }
        }
        "send" => {
            reject_unknown(
                &options,
                &[
                    "--wallet",
                    "--node",
                    "--to",
                    "--amount",
                    "--fee",
                    "--fee-rate",
                ],
            )?;
            let destination = parse_address(required(&options, "--to")?)?;
            let amount = parse_coin_amount(required(&options, "--amount")?)?;
            let fee_policy = parse_fee_policy(&options)?;
            let passphrase = read_passphrase("Wallet passphrase: ")?;
            let wallet = Wallet::open(&wallet_path, &passphrase)?;
            let client = connect_node(options.get("--node"))?;
            let mut utxos = Vec::new();
            for (_, keypair) in wallet.entries() {
                utxos.extend(get_address_utxos(&client, keypair.address())?);
            }
            let payment = wallet.build_payment(&utxos, destination, amount, fee_policy)?;
            let txid = payment.transaction.txid()?;
            match client.send_transaction(payment.transaction)? {
                P2pMessage::Accepted {
                    object,
                    id,
                    relay_failures,
                    ..
                } if object == "transaction" && id == txid => {
                    println!(
                        "Accepted transaction {} with fee {}",
                        encode_hex(&id),
                        format_coin_amount(payment.fee)
                    );
                    for failure in relay_failures {
                        eprintln!("Peer relay failed: {failure}");
                    }
                }
                P2pMessage::Rejected { reason } => {
                    return Err(format!("node rejected transaction: {reason}").into());
                }
                other => return Err(unexpected_response(other).into()),
            }
        }
        other => return Err(format!("unknown command {other:?}; use --help").into()),
    }
    Ok(())
}

fn parse_options(
    args: impl Iterator<Item = String>,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    let mut options = HashMap::new();
    let mut args = args;
    while let Some(option) = args.next() {
        if !option.starts_with("--") {
            return Err(format!("unexpected argument {option:?}").into());
        }
        let value = args
            .next()
            .ok_or_else(|| format!("{option} requires a value"))?;
        if options.insert(option.clone(), value).is_some() {
            return Err(format!("option {option} was provided more than once").into());
        }
    }
    Ok(options)
}

fn reject_unknown(
    options: &HashMap<String, String>,
    allowed: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(unknown) = options
        .keys()
        .find(|option| !allowed.contains(&option.as_str()))
    {
        return Err(format!("unknown option {unknown:?}; use --help").into());
    }
    Ok(())
}

fn required<'a>(
    options: &'a HashMap<String, String>,
    option: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    options
        .get(option)
        .map(String::as_str)
        .ok_or_else(|| format!("send requires {option}").into())
}

fn parse_suite(value: &str) -> Result<SignatureSuite, Box<dyn std::error::Error>> {
    let id: u8 = value.parse()?;
    SignatureSuite::from_wire_id(id)
        .filter(|suite| suite.is_standardized())
        .ok_or_else(|| format!("unsupported or non-standard suite ID {id}").into())
}

fn parse_fee_policy(
    options: &HashMap<String, String>,
) -> Result<FeePolicy, Box<dyn std::error::Error>> {
    match (options.get("--fee"), options.get("--fee-rate")) {
        (Some(fee), None) => Ok(FeePolicy::Absolute(parse_coin_amount(fee)?)),
        (None, Some(rate)) => Ok(FeePolicy::RatePerByte(rate.parse()?)),
        (Some(_), Some(_)) => Err("choose either --fee or --fee-rate, not both".into()),
        (None, None) => Err("send requires either --fee or --fee-rate".into()),
    }
}

fn parse_address(value: &str) -> Result<Address, Box<dyn std::error::Error>> {
    let (suite_id, hash) = value
        .split_once(':')
        .ok_or("address must be SUITE_ID:64_HEX_CHARACTERS")?;
    if hash.contains(':') || hash.len() != 64 {
        return Err("address must be SUITE_ID:64_HEX_CHARACTERS".into());
    }
    Ok(Address {
        suite: parse_suite(suite_id)?,
        public_key_hash: decode_hash(hash)?,
    })
}

fn decode_hash(value: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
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
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn format_address(address: Address) -> String {
    format!(
        "{}:{}",
        address.suite.wire_id(),
        encode_hex(&address.public_key_hash)
    )
}

fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

fn read_new_passphrase() -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let passphrase = read_passphrase("New wallet passphrase (12+ characters): ")?;
    let confirmation = read_passphrase("Confirm wallet passphrase: ")?;
    if *passphrase != *confirmation {
        return Err("passphrases do not match".into());
    }
    Ok(passphrase)
}

fn print_addresses(wallet: &Wallet) {
    for (label, keypair) in wallet.entries() {
        println!("{label}: {}", format_address(keypair.address()));
    }
}

fn connect_node(value: Option<&String>) -> Result<P2pClient, Box<dyn std::error::Error>> {
    let node = value.map_or(DEFAULT_NODE, String::as_str);
    let address: SocketAddr = node
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("node address {node:?} resolved to no endpoints"))?;
    let client = P2pClient::new(address);
    match client.get_tip()? {
        P2pMessage::Tip { network_id, .. } if network_id == *NETWORK_ID => Ok(client),
        P2pMessage::Tip { .. } => Err("node reports a different network ID".into()),
        other => Err(unexpected_response(other).into()),
    }
}

fn get_address_utxos(
    client: &P2pClient,
    address: Address,
) -> Result<Vec<AddressUtxo>, Box<dyn std::error::Error>> {
    let mut result = Vec::new();
    let mut offset = 0u64;
    loop {
        match client.get_address_utxos(address, offset, MAX_ADDRESS_PAGE_SIZE)? {
            P2pMessage::AddressUtxosData {
                total,
                utxos,
                offset: response_offset,
                ..
            } if response_offset == offset => {
                let received = u64::try_from(utxos.len())?;
                result.extend(utxos);
                offset = offset
                    .checked_add(received)
                    .ok_or("UTXO pagination offset overflow")?;
                if offset >= total || received == 0 {
                    return Ok(result);
                }
            }
            P2pMessage::Rejected { reason } => {
                return Err(format!("node rejected UTXO query: {reason}").into());
            }
            other => return Err(unexpected_response(other).into()),
        }
    }
}

fn get_address_history(
    client: &P2pClient,
    address: Address,
    max_entries: usize,
) -> Result<Vec<AddressActivity>, Box<dyn std::error::Error>> {
    let mut result = Vec::new();
    let mut offset = 0u64;
    loop {
        match client.get_address_history(address, offset, MAX_ADDRESS_PAGE_SIZE)? {
            P2pMessage::AddressHistoryData {
                total,
                entries,
                offset: response_offset,
                ..
            } if response_offset == offset => {
                let received = u64::try_from(entries.len())?;
                result.extend(
                    entries
                        .into_iter()
                        .take(max_entries.saturating_sub(result.len())),
                );
                if result.len() >= max_entries {
                    return Ok(result);
                }
                offset = offset
                    .checked_add(received)
                    .ok_or("history pagination offset overflow")?;
                if offset >= total || received == 0 {
                    return Ok(result);
                }
            }
            P2pMessage::Rejected { reason } => {
                return Err(format!("node rejected history query: {reason}").into());
            }
            other => return Err(unexpected_response(other).into()),
        }
    }
}

fn print_activity(activity: &AddressActivity) {
    let kind = if activity.coinbase {
        "coinbase"
    } else {
        "transaction"
    };
    println!(
        "  height {} {kind} {} received {} spent {}",
        activity.height,
        encode_hex(&activity.txid),
        format_coin_amount(activity.received),
        format_coin_amount(activity.spent)
    );
}

fn parse_limit(value: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let limit: usize = value.parse()?;
    if limit == 0 {
        return Err("--limit must be positive".into());
    }
    Ok(limit)
}

fn unexpected_response(response: P2pMessage) -> String {
    format!("unexpected response from node: {response:?}")
}

fn print_usage() {
    println!("pq-pow-wallet commands:");
    println!("  wallet init [--wallet FILE] [--suite ID] [--label NAME]");
    println!("  wallet list [--wallet FILE]");
    println!("  wallet new-address [--wallet FILE] [--suite ID] [--label NAME]");
    println!("  wallet change-passphrase [--wallet FILE]");
    println!("  wallet balance [--wallet FILE] [--node HOST:PORT]");
    println!("  wallet history [--wallet FILE] [--node HOST:PORT] [--limit N]");
    println!(
        "  wallet send [--wallet FILE] [--node HOST:PORT] --to SUITE_ID:HASH --amount COINS (--fee COINS | --fee-rate ATOMIC_UNITS_PER_BYTE)"
    );
    println!("Defaults: wallet={DEFAULT_WALLET_PATH}, node={DEFAULT_NODE}, suite=32 (ML-DSA-44).");
    println!("Wallet passphrases are prompted without echo; at least 12 characters are required.");
    println!("A zero fee is valid: use --fee 0 or --fee-rate 0.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_parser_accepts_only_standardized_suite_tagged_hashes() {
        let address =
            parse_address("32:0000000000000000000000000000000000000000000000000000000000000000")
                .unwrap();
        assert_eq!(address.suite, SignatureSuite::MlDsa44);
        assert_eq!(address.public_key_hash, [0; 32]);
        assert!(
            parse_address("1:0000000000000000000000000000000000000000000000000000000000000000")
                .is_err()
        );
        assert!(
            parse_address("32:000000000000000000000000000000000000000000000000000000000000000g")
                .is_err()
        );
    }

    #[test]
    fn fee_options_parse_zero_without_treating_it_as_missing() {
        assert_eq!(
            parse_fee_policy(&HashMap::from([("--fee".into(), "0".into())])).unwrap(),
            FeePolicy::Absolute(0)
        );
        assert_eq!(
            parse_fee_policy(&HashMap::from([("--fee-rate".into(), "0".into())])).unwrap(),
            FeePolicy::RatePerByte(0)
        );
        assert!(parse_fee_policy(&HashMap::new()).is_err());
        assert!(
            parse_fee_policy(&HashMap::from([
                ("--fee".into(), "0".into()),
                ("--fee-rate".into(), "0".into())
            ]))
            .is_err()
        );
    }
}
