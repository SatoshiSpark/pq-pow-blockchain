fn main() {
    if let Err(error) = pq_pow_wallet_app::run(pq_pow_wallet_app::default_wallet_path()) {
        eprintln!("Wallet app failed: {error}");
        std::process::exit(1);
    }
}
