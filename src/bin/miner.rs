use std::{
    env,
    net::{SocketAddr, ToSocketAddrs},
    time::Duration,
};

use pq_pow_blockchain::{Address, RandomXMode, SignatureSuite, WeightedPayoutProvider, run_miner};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mut node = "127.0.0.1:18444".to_owned();
    let mut payouts = Vec::new();
    let mut threads = 1usize;
    let mut mode = RandomXMode::Light;
    let mut poll_interval = Duration::from_secs(2);

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            "--node" => node = required_value(&mut args, "--node")?,
            "--payout" => payouts.push(parse_payout(&required_value(&mut args, "--payout")?)?),
            "--threads" => {
                threads = required_value(&mut args, "--threads")?.parse()?;
            }
            "--randomx-mode" => {
                mode = match required_value(&mut args, "--randomx-mode")?.as_str() {
                    "light" => RandomXMode::Light,
                    "full" => RandomXMode::Full,
                    other => return Err(format!("unknown RandomX mode {other:?}").into()),
                };
            }
            "--poll-ms" => {
                let milliseconds: u64 = required_value(&mut args, "--poll-ms")?.parse()?;
                poll_interval = Duration::from_millis(milliseconds);
            }
            other => return Err(format!("unknown option {other:?}; use --help").into()),
        }
    }

    if payouts.is_empty() {
        return Err("at least one --payout suite-id:hash[:weight] is required".into());
    }
    let node_address: SocketAddr = node
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| format!("node address {node:?} resolved to no endpoints"))?;
    let payout = WeightedPayoutProvider::new(payouts)?;
    eprintln!("Connecting to node {node_address}; mode={mode:?}, workers={threads}");
    run_miner(node_address, &payout, threads, mode, poll_interval)?;
    Ok(())
}

fn required_value(
    args: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value").into())
}

fn parse_payout(specification: &str) -> Result<(Address, u64), Box<dyn std::error::Error>> {
    let mut parts = specification.split(':');
    let suite_id: u8 = parts.next().ok_or("payout suite ID is missing")?.parse()?;
    let suite = SignatureSuite::from_wire_id(suite_id)
        .filter(|suite| suite.is_standardized())
        .ok_or_else(|| format!("unsupported or non-standard signature suite ID {suite_id}"))?;
    let public_key_hash = parse_hash(parts.next().ok_or("payout hash is missing")?)?;
    let weight = parts.next().map_or(Ok(1), str::parse)?;
    if parts.next().is_some() {
        return Err("payout must be suite-id:hash[:weight]".into());
    }
    if weight == 0 {
        return Err("payout weight must be positive".into());
    }
    Ok((
        Address {
            suite,
            public_key_hash,
        },
        weight,
    ))
}

fn parse_hash(value: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if value.len() != 64 {
        return Err("payout hash must contain exactly 64 hexadecimal characters".into());
    }
    let mut hash = [0; 32];
    let pairs = value.as_bytes().as_chunks::<2>().0;
    for (index, pair) in pairs.iter().enumerate() {
        let high = hex_nibble(pair[0]).ok_or("payout hash is not hexadecimal")?;
        let low = hex_nibble(pair[1]).ok_or("payout hash is not hexadecimal")?;
        hash[index] = high << 4 | low;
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

fn print_usage() {
    println!("pq-pow-miner [--node HOST:PORT] [--payout SUITE_ID:HASH[:WEIGHT] ...]");
    println!("              [--threads N] [--randomx-mode light|full] [--poll-ms N]");
    println!("Defaults: node=127.0.0.1:18444, threads=1, mode=light, poll=2000ms.");
    println!("Full-memory mode supports one worker; it allocates the RandomX dataset.");
    println!("Standardized suite IDs: 32-46. HASH is 64 hex chars; weight defaults to 1.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payout_parser_accepts_standard_suite_and_optional_weight() {
        let (address, weight) =
            parse_payout("32:0000000000000000000000000000000000000000000000000000000000000000:3")
                .unwrap();
        assert_eq!(address.suite, SignatureSuite::MlDsa44);
        assert_eq!(address.public_key_hash, [0; 32]);
        assert_eq!(weight, 3);

        assert_eq!(
            parse_payout("46:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                .unwrap()
                .1,
            1
        );
    }

    #[test]
    fn payout_parser_rejects_nonstandard_suites_and_malformed_hashes() {
        assert!(
            parse_payout("1:0000000000000000000000000000000000000000000000000000000000000000")
                .is_err()
        );
        assert!(
            parse_payout("32:000000000000000000000000000000000000000000000000000000000000000g")
                .is_err()
        );
        assert!(
            parse_payout("32:0000000000000000000000000000000000000000000000000000000000000000:0")
                .is_err()
        );
    }
}
