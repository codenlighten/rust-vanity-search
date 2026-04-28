# bsv-keygen

High-performance Rust CLI for finding Bitcoin SV-style vanity addresses using all CPU cores.

## Features

- Multi-core worker threads (defaults to available CPU cores)
- Compressed or uncompressed P2PKH vanity search
- Live throughput display in MH/s
- Outputs matching address + private key (hex/WIF) + public key hex

## Usage

Search for a prefix:

```bash
cargo run -- 1Greg
```

Custom threads:

```bash
cargo run -- 1Greg --threads 16
```

Uncompressed address mode:

```bash
cargo run -- 1Greg --uncompressed
```

Case-insensitive prefix matching:

```bash
cargo run -- 1Greg --case-insensitive
```

Fixed-duration benchmark mode (measures search throughput without waiting for a match):

```bash
cargo run --release -- 1ab --threads 16 --benchmark-seconds 10
```

Thread-scaling sweep mode (auto-runs 1..N threads and reports scaling):

```bash
cargo run --release -- --sweep-seconds 3 --sweep-max-threads 16
```

More stable sweep with repeats + knee detection threshold:

```bash
cargo run --release -- --sweep-seconds 2 --sweep-max-threads 16 --sweep-repeats 3 --sweep-eff-threshold 0.90
```

Sweep export to CSV (for plotting and branch comparisons):

```bash
cargo run --release -- --sweep-seconds 2 --sweep-max-threads 16 --sweep-repeats 3 --sweep-csv ./sweep.csv
```

In benchmark mode, live per-second rate logs are suppressed to reduce measurement overhead.

In sweep mode, the tool prints:
- `median_mhps`: median throughput across repeats at each thread count
- `best_mhps`: best observed throughput across repeats at each thread count
- `mhps_per_thread`: efficiency indicator (higher is better)

It also prints an automatic recommendation:
- If a knee is detected (per-thread efficiency drops below threshold), recommend just before the knee.
- Otherwise recommend the thread count with best median throughput.

CSV columns:
- `threads`
- `median_mhps`
- `best_mhps`
- `mhps_per_thread`
- `efficiency_ratio`
- `is_best`
- `is_knee`

## Performance notes

- For a **single prefix**, Bloom filters usually do **not** help and can slow things down.
- Bloom filters are useful when matching against a **large set of candidate prefixes/patterns**.
- Biggest speed factors are:
	- secp256k1 implementation speed
	- number of CPU cores
	- minimizing per-attempt allocations and branching
	- algorithmic strategy (incremental EC point stepping vs full pubkey recomputation)

### Current baseline in this workspace

- Linux, release profile, 2 threads: about **0.34 MH/s** average in 10-second benchmark mode.
- Linux sweep sample (1-second points): 1 thread ≈ 0.17 MH/s, 2 threads ≈ 0.34 MH/s, 3 threads ≈ 0.49 MH/s.
- Linux enhanced sweep sample (1-second points, repeats=2): best median at 4 threads ≈ 0.59 MH/s; no knee below 90% efficiency.
- This is a baseline for this specific environment; absolute numbers will vary by CPU and compiler settings.

## Security notes

- BSV uses the same secp256k1 curve, Base58Check, and legacy P2PKH version bytes as Bitcoin mainnet.
- Keep private keys secret. Never commit real private keys.
# rust-vanity-search
