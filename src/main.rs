use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};
use std::env;
use std::fs::File;
use std::io::Write;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct Config {
    target_prefix: String,
    threads: usize,
    compressed: bool,
    case_sensitive: bool,
    benchmark_seconds: Option<u64>,
    sweep_seconds: Option<u64>,
    sweep_max_threads: Option<usize>,
    sweep_repeats: usize,
    sweep_efficiency_threshold: f64,
    sweep_csv_path: Option<String>,
}

struct SweepRow {
    threads: usize,
    median_mhps: f64,
    best_mhps: f64,
    mhps_per_thread: f64,
    efficiency_ratio: f64,
}

struct Winner {
    thread_id: usize,
    private_key: [u8; 32],
    address: String,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let hash = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripe = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripe);
    out
}

fn base58check(payload: &[u8]) -> String {
    let first = sha256(payload);
    let second = sha256(&first);

    let mut full = Vec::with_capacity(payload.len() + 4);
    full.extend_from_slice(payload);
    full.extend_from_slice(&second[0..4]);

    bs58::encode(full).into_string()
}

fn base58check_into(payload: &[u8], out: &mut String) {
    let first = sha256(payload);
    let second = sha256(&first);

    let mut full = [0u8; 25];
    full[..21].copy_from_slice(payload);
    full[21..].copy_from_slice(&second[0..4]);

    out.clear();
    bs58::encode(full)
        .onto(out)
        .expect("base58 encoding to String should not fail");
}

fn wif_from_private_key(private_key_bytes: &[u8; 32], compressed: bool) -> String {
    let mut payload = Vec::with_capacity(34);
    payload.push(0x80); // mainnet private key prefix
    payload.extend_from_slice(private_key_bytes);
    if compressed {
        payload.push(0x01);
    }
    base58check(&payload)
}

fn p2pkh_address_from_pubkey_into(pubkey: &[u8], out: &mut String) {
    let pubkey_hash = hash160(pubkey);

    let mut payload = [0u8; 21];
    payload[0] = 0x00; // mainnet P2PKH prefix (also used by BSV)
    payload[1..].copy_from_slice(&pubkey_hash);

    base58check_into(&payload, out);
}

fn random_valid_secret_key(rng: &mut ChaCha20Rng) -> SecretKey {
    let mut candidate = [0u8; 32];
    loop {
        rng.fill_bytes(&mut candidate);
        if let Ok(sk) = SecretKey::from_slice(&candidate) {
            return sk;
        }
    }
}

fn matches_prefix(candidate: &str, target: &str, case_sensitive: bool) -> bool {
    let candidate = candidate.as_bytes();
    let target = target.as_bytes();

    if target.len() > candidate.len() {
        return false;
    }

    if case_sensitive {
        candidate[..target.len()] == *target
    } else {
        candidate
            .iter()
            .take(target.len())
            .zip(target.iter())
            .all(|(c, t)| c.to_ascii_lowercase() == *t)
    }
}

fn parse_config() -> Result<Config, String> {
    let mut args = env::args().skip(1);

    let mut target_prefix: Option<String> = None;
    let mut threads: Option<usize> = None;
    let mut compressed = true;
    let mut case_sensitive = true;
    let mut benchmark_seconds: Option<u64> = None;
    let mut sweep_seconds: Option<u64> = None;
    let mut sweep_max_threads: Option<usize> = None;
    let mut sweep_repeats: usize = 1;
    let mut sweep_efficiency_threshold: f64 = 0.90;
    let mut sweep_csv_path: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Err(
                    "Usage: cargo run -- <prefix> [--threads N] [--uncompressed] [--case-insensitive]\n\
                         Optional benchmark mode: [--benchmark-seconds N]\n\
                                Optional scaling sweep: [--sweep-seconds N] [--sweep-max-threads N] [--sweep-repeats N]\n\
                                Sweep tuning: [--sweep-eff-threshold F] (default 0.90)\n\
                                Sweep export: [--sweep-csv <path>]\n\
                     Example: cargo run -- 1Greg --threads 16\n\
                     If prefix does not start with '1', it will be automatically prefixed with '1'."
                        .to_string(),
                );
            }
            "--threads" | "-t" => {
                let value = args
                    .next()
                    .ok_or_else(|| "Missing value for --threads".to_string())?;
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| "Invalid --threads value".to_string())?;
                if parsed == 0 {
                    return Err("--threads must be at least 1".to_string());
                }
                threads = Some(parsed);
            }
            "--uncompressed" => compressed = false,
            "--case-insensitive" => case_sensitive = false,
            "--benchmark-seconds" | "-b" => {
                let value = args
                    .next()
                    .ok_or_else(|| "Missing value for --benchmark-seconds".to_string())?;
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| "Invalid --benchmark-seconds value".to_string())?;
                if parsed == 0 {
                    return Err("--benchmark-seconds must be at least 1".to_string());
                }
                benchmark_seconds = Some(parsed);
            }
            "--sweep-seconds" => {
                let value = args
                    .next()
                    .ok_or_else(|| "Missing value for --sweep-seconds".to_string())?;
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| "Invalid --sweep-seconds value".to_string())?;
                if parsed == 0 {
                    return Err("--sweep-seconds must be at least 1".to_string());
                }
                sweep_seconds = Some(parsed);
            }
            "--sweep-max-threads" => {
                let value = args
                    .next()
                    .ok_or_else(|| "Missing value for --sweep-max-threads".to_string())?;
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| "Invalid --sweep-max-threads value".to_string())?;
                if parsed == 0 {
                    return Err("--sweep-max-threads must be at least 1".to_string());
                }
                sweep_max_threads = Some(parsed);
            }
            "--sweep-repeats" => {
                let value = args
                    .next()
                    .ok_or_else(|| "Missing value for --sweep-repeats".to_string())?;
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| "Invalid --sweep-repeats value".to_string())?;
                if parsed == 0 {
                    return Err("--sweep-repeats must be at least 1".to_string());
                }
                sweep_repeats = parsed;
            }
            "--sweep-eff-threshold" => {
                let value = args
                    .next()
                    .ok_or_else(|| "Missing value for --sweep-eff-threshold".to_string())?;
                let parsed = value
                    .parse::<f64>()
                    .map_err(|_| "Invalid --sweep-eff-threshold value".to_string())?;
                if !(0.0..=1.0).contains(&parsed) {
                    return Err("--sweep-eff-threshold must be between 0.0 and 1.0".to_string());
                }
                sweep_efficiency_threshold = parsed;
            }
            "--sweep-csv" => {
                let value = args
                    .next()
                    .ok_or_else(|| "Missing value for --sweep-csv".to_string())?;
                if value.trim().is_empty() {
                    return Err("--sweep-csv path must not be empty".to_string());
                }
                sweep_csv_path = Some(value);
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown option: {other}"));
            }
            other => {
                if target_prefix.is_some() {
                    return Err("Prefix provided multiple times".to_string());
                }
                target_prefix = Some(other.to_string());
            }
        }
    }

    if benchmark_seconds.is_some() && sweep_seconds.is_some() {
        return Err("Use either --benchmark-seconds or --sweep-seconds, not both".to_string());
    }

    if sweep_max_threads.is_some() && sweep_seconds.is_none() {
        return Err("--sweep-max-threads requires --sweep-seconds".to_string());
    }

    if sweep_seconds.is_none() && sweep_repeats != 1 {
        return Err("--sweep-repeats requires --sweep-seconds".to_string());
    }

    if sweep_seconds.is_none() && sweep_csv_path.is_some() {
        return Err("--sweep-csv requires --sweep-seconds".to_string());
    }

    let mut prefix = if let Some(prefix) = target_prefix {
        prefix
    } else if sweep_seconds.is_some() {
        "1a".to_string()
    } else {
        return Err("Missing prefix. Example: cargo run -- 1Greg --threads 8".to_string());
    };

    if !prefix.starts_with('1') {
        prefix = format!("1{prefix}");
    }

    if !prefix
        .chars()
        .all(|c| "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(c))
    {
        return Err("Prefix contains non-Base58 characters".to_string());
    }

    let target_prefix = if case_sensitive {
        prefix
    } else {
        prefix.to_ascii_lowercase()
    };

    Ok(Config {
        target_prefix,
        threads: threads.unwrap_or_else(|| {
            thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        }),
        compressed,
        case_sensitive,
        benchmark_seconds,
        sweep_seconds,
        sweep_max_threads,
        sweep_repeats,
        sweep_efficiency_threshold,
        sweep_csv_path,
    })
}

fn median(mut values: Vec<f64>) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
}

fn parse_avg_rate(output: &str) -> Option<f64> {
    let line = output.lines().find(|line| line.starts_with("Avg rate:"))?;
    let remainder = line.strip_prefix("Avg rate:")?.trim();
    let value_text = remainder.split_whitespace().next()?;
    value_text.parse::<f64>().ok()
}

fn write_sweep_csv(
    path: &str,
    seconds: u64,
    repeats: usize,
    threshold: f64,
    rows: &[SweepRow],
    best_threads: usize,
    knee_threads: Option<usize>,
) -> Result<(), String> {
    let mut file = File::create(path).map_err(|e| format!("Failed to create CSV file: {e}"))?;

    writeln!(
        file,
        "threads,median_mhps,best_mhps,mhps_per_thread,efficiency_ratio,is_best,is_knee"
    )
    .map_err(|e| format!("Failed to write CSV header: {e}"))?;

    for row in rows {
        let is_best = row.threads == best_threads;
        let is_knee = knee_threads == Some(row.threads);
        writeln!(
            file,
            "{},{:.6},{:.6},{:.6},{:.6},{},{}",
            row.threads,
            row.median_mhps,
            row.best_mhps,
            row.mhps_per_thread,
            row.efficiency_ratio,
            is_best,
            is_knee
        )
        .map_err(|e| format!("Failed to write CSV row: {e}"))?;
    }

    writeln!(file, "# sweep_seconds={}", seconds)
        .map_err(|e| format!("Failed to write CSV metadata: {e}"))?;
    writeln!(file, "# sweep_repeats={}", repeats)
        .map_err(|e| format!("Failed to write CSV metadata: {e}"))?;
    writeln!(file, "# sweep_eff_threshold={:.6}", threshold)
        .map_err(|e| format!("Failed to write CSV metadata: {e}"))?;

    Ok(())
}

fn run_thread_sweep(config: &Config) -> Result<(), String> {
    let seconds = config
        .sweep_seconds
        .ok_or_else(|| "Sweep seconds missing".to_string())?;
    let max_threads = config.sweep_max_threads.unwrap_or_else(|| {
        thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    });

    let exe = env::current_exe().map_err(|e| format!("Failed to locate executable: {e}"))?;

    println!("=== Thread Scaling Sweep ===");
    println!("Duration per point: {}s", seconds);
    println!("Thread range: 1..={}", max_threads);
    println!("Repeats per point: {}", config.sweep_repeats);
    println!(
        "Efficiency knee threshold: {:.2}",
        config.sweep_efficiency_threshold
    );
    println!();
    println!("threads | median_mhps | best_mhps | mhps_per_thread");
    println!("--------+-------------+-----------+----------------");

    let mut best: Option<(usize, f64)> = None;
    let mut rows: Vec<SweepRow> = Vec::with_capacity(max_threads);

    for threads in 1..=max_threads {
        let mut samples = Vec::with_capacity(config.sweep_repeats);

        for _ in 0..config.sweep_repeats {
            let mut cmd = Command::new(&exe);
            cmd.arg(&config.target_prefix)
                .arg("--threads")
                .arg(threads.to_string())
                .arg("--benchmark-seconds")
                .arg(seconds.to_string());

            if !config.compressed {
                cmd.arg("--uncompressed");
            }

            let output = cmd
                .output()
                .map_err(|e| format!("Failed to run sweep point {threads}: {e}"))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!(
                    "Sweep point {} failed with status {}: {}",
                    threads, output.status, stderr
                ));
            }

            let stdout = String::from_utf8_lossy(&output.stdout);
            let avg_mhps = parse_avg_rate(&stdout)
                .ok_or_else(|| format!("Could not parse Avg rate from sweep point {threads}"))?;
            samples.push(avg_mhps);
        }

        let median_mhps = median(samples.clone())
            .ok_or_else(|| format!("Could not compute median for thread {threads}"))?;
        let best_mhps = samples.into_iter().fold(f64::NEG_INFINITY, f64::max);
        let per_thread = median_mhps / threads as f64;

        println!(
            "{:>7} | {:>11.2} | {:>9.2} | {:>14.4}",
            threads, median_mhps, best_mhps, per_thread
        );

        rows.push(SweepRow {
            threads,
            median_mhps,
            best_mhps,
            mhps_per_thread: per_thread,
            efficiency_ratio: 0.0,
        });

        match best {
            Some((_, best_rate)) if median_mhps <= best_rate => {}
            _ => best = Some((threads, median_mhps)),
        }
    }

    let baseline_eff = rows
        .first()
        .map(|row| row.mhps_per_thread)
        .unwrap_or(0.0);

    for row in &mut rows {
        row.efficiency_ratio = if baseline_eff > 0.0 {
            row.mhps_per_thread / baseline_eff
        } else {
            0.0
        };
    }

    let mut knee_threads: Option<usize> = None;
    if baseline_eff > 0.0 {
        for row in rows.iter().skip(1) {
            if row.efficiency_ratio < config.sweep_efficiency_threshold {
                knee_threads = Some(row.threads);
                break;
            }
        }
    }

    if let Some((best_threads, best_rate)) = best {
        println!();
        println!(
            "Best observed (median): {} threads at {:.2} MH/s",
            best_threads, best_rate
        );

        if let Some(knee) = knee_threads {
            let recommended = knee.saturating_sub(1).max(1);
            println!(
                "Knee detected at {} threads (< {:.0}% per-thread efficiency). Recommended: {} threads.",
                knee,
                config.sweep_efficiency_threshold * 100.0,
                recommended
            );
        } else {
            println!(
                "No knee detected above {:.0}% threshold. Recommended: {} threads.",
                config.sweep_efficiency_threshold * 100.0,
                best_threads
            );
        }

        if let Some(path) = &config.sweep_csv_path {
            write_sweep_csv(
                path,
                seconds,
                config.sweep_repeats,
                config.sweep_efficiency_threshold,
                &rows,
                best_threads,
                knee_threads,
            )?;
            println!("Sweep CSV written: {}", path);
        }
    }

    Ok(())
}

fn main() {
    let config = match parse_config() {
        Ok(cfg) => cfg,
        Err(help_or_error) => {
            eprintln!("{help_or_error}");
            return;
        }
    };

    if config.sweep_seconds.is_some() {
        if let Err(err) = run_thread_sweep(&config) {
            eprintln!("Sweep failed: {err}");
        }
        return;
    }

    println!("=== BSV Vanity Finder (multi-core) ===");
    println!("Target prefix: {}", config.target_prefix);
    println!("Threads: {}", config.threads);
    println!(
        "Mode: {}",
        if config.compressed {
            "compressed pubkey addresses"
        } else {
            "uncompressed pubkey addresses"
        }
    );
    if let Some(seconds) = config.benchmark_seconds {
        println!("Benchmark mode: enabled ({}s)", seconds);
    }

    let start = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicU64::new(0));
    let (tx, rx) = mpsc::channel::<Winner>();

    let mut handles = Vec::with_capacity(config.threads);
    let flush_mask = 0x3fffu64; // flush every 16384 attempts
    let stats_enabled = config.benchmark_seconds.is_none();

    for thread_id in 0..config.threads {
        let tx_clone = tx.clone();
        let found_clone = Arc::clone(&found);
        let attempts_clone = Arc::clone(&attempts);
        let target_prefix = config.target_prefix.clone();
        let compressed = config.compressed;
        let case_sensitive = config.case_sensitive;
        let benchmark_mode = config.benchmark_seconds.is_some();

        handles.push(thread::spawn(move || {
            let secp = Secp256k1::new();
            let mut rng = ChaCha20Rng::from_entropy();
            let one = Scalar::ONE;
            let mut secret_key = random_valid_secret_key(&mut rng);
            let mut public_key = PublicKey::from_secret_key(&secp, &secret_key);
            let mut address = String::with_capacity(48);
            let mut local_attempts = 0u64;

            while !found_clone.load(Ordering::Relaxed) {
                if compressed {
                    let serialized = public_key.serialize();
                    p2pkh_address_from_pubkey_into(&serialized, &mut address);
                } else {
                    let serialized = public_key.serialize_uncompressed();
                    p2pkh_address_from_pubkey_into(&serialized, &mut address);
                }
                local_attempts += 1;

                if local_attempts & flush_mask == 0 {
                    attempts_clone.fetch_add(flush_mask + 1, Ordering::Relaxed);
                }

                if !benchmark_mode && matches_prefix(&address, &target_prefix, case_sensitive) {
                    found_clone.store(true, Ordering::SeqCst);
                    let _ = tx_clone.send(Winner {
                        thread_id,
                        private_key: secret_key.secret_bytes(),
                        address: address.clone(),
                    });
                    break;
                }

                match (
                    secret_key.add_tweak(&one),
                    public_key.add_exp_tweak(&secp, &one),
                ) {
                    (Ok(next_secret), Ok(next_public)) => {
                        secret_key = next_secret;
                        public_key = next_public;
                    }
                    _ => {
                        // Rare edge case near curve order: reseed and continue.
                        secret_key = random_valid_secret_key(&mut rng);
                        public_key = PublicKey::from_secret_key(&secp, &secret_key);
                    }
                }
            }

            let remainder = local_attempts & flush_mask;
            if remainder != 0 {
                attempts_clone.fetch_add(remainder, Ordering::Relaxed);
            }
        }));
    }

    let stats_handle = if stats_enabled {
        let found_for_stats = Arc::clone(&found);
        let attempts_for_stats = Arc::clone(&attempts);
        Some(thread::spawn(move || {
            let mut last_total = 0u64;
            while !found_for_stats.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(1));
                let total = attempts_for_stats.load(Ordering::Relaxed);
                let delta = total.saturating_sub(last_total);
                last_total = total;
                eprintln!(
                    "rate: {:.2} MH/s | total: {}",
                    delta as f64 / 1_000_000.0,
                    total
                );
            }
        }))
    } else {
        None
    };

    let benchmark_timer = config.benchmark_seconds.map(|seconds| {
        let found_for_timer = Arc::clone(&found);
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(seconds));
            found_for_timer.store(true, Ordering::SeqCst);
        })
    });

    drop(tx);
    let winner = if config.benchmark_seconds.is_some() {
        None
    } else {
        match rx.recv() {
            Ok(win) => Some(win),
            Err(_) => {
                eprintln!("No winner found before workers exited.");
                found.store(true, Ordering::SeqCst);
                for handle in handles {
                    let _ = handle.join();
                }
                if let Some(timer) = benchmark_timer {
                    let _ = timer.join();
                }
                if let Some(handle) = stats_handle {
                    let _ = handle.join();
                }
                return;
            }
        }
    };

    if config.benchmark_seconds.is_some() {
        if let Some(timer) = benchmark_timer {
            let _ = timer.join();
        }
    } else {
        found.store(true, Ordering::SeqCst);
    }

    for handle in handles {
        let _ = handle.join();
    }
    if let Some(handle) = stats_handle {
        let _ = handle.join();
    }

    let elapsed = start.elapsed();
    let total_attempts = attempts.load(Ordering::Relaxed);

    if let Some(winner) = winner {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&winner.private_key)
            .expect("winner private key should be valid SecretKey");
        let public_key = PublicKey::from_secret_key(&secp, &secret_key);
        let public_hex = if config.compressed {
            hex::encode(public_key.serialize())
        } else {
            hex::encode(public_key.serialize_uncompressed())
        };

        let private_hex = hex::encode(winner.private_key);
        let private_wif = wif_from_private_key(&winner.private_key, config.compressed);

        println!();
        println!("Found by thread: {}", winner.thread_id);
        println!("Matched address: {}", winner.address);
        println!("Private key (hex): {private_hex}");
        println!("Private key WIF:   {private_wif}");
        println!("Public key (hex):  {public_hex}");
        println!();
    } else {
        println!();
        println!("Benchmark completed (no prefix match attempt in this mode).");
        println!();
    }

    println!("Attempts: {}", total_attempts);
    println!("Elapsed:  {:.3}s", elapsed.as_secs_f64());
    println!(
        "Avg rate: {:.2} MH/s",
        (total_attempts as f64 / elapsed.as_secs_f64()) / 1_000_000.0
    );
}
