# STATUS

## 1. Project Overview
`bsv-keygen` is now a Rust CLI focused on high-speed Bitcoin SV-style vanity address search using multi-core CPU parallelism. It derives secp256k1 keys and Base58Check P2PKH addresses, stopping immediately when a matching prefix is found.

## 2. Progress
- Initialized a new Rust project with required crypto dependencies.
- Replaced single key generation flow with multicore vanity finder workers.
- Added CLI parsing for prefix, thread count, compression mode, and case-insensitive matching.
- Implemented lock-free stop signal and winner channel for immediate termination on match.
- Implemented per-thread candidate walking and low-overhead attempt counters.
- Added live throughput reporting (MH/s) and final performance summary.
- Verified successful compile and execution in both debug and release profiles.
- Added hot-path optimizations to reduce per-attempt allocations.
- Added fixed-duration benchmark mode (`--benchmark-seconds N`) for reproducible throughput testing.
- Implemented incremental EC point stepping (`+G` per attempt) using `add_tweak`/`add_exp_tweak`.
- Reduced benchmark measurement overhead by disabling stats output during timed benchmark mode.
- Verified current release baseline around 0.34 MH/s on current Linux environment with 2 threads (10-second benchmark).
- Evaluated aggressive compiler-flag tuning and reverted it after measured regression.
- Added built-in thread-scaling sweep mode (`--sweep-seconds`, `--sweep-max-threads`) for automated throughput curve generation.
- Verified sweep sample: 1 thread ≈ 0.17 MH/s, 2 threads ≈ 0.34 MH/s, 3 threads ≈ 0.49 MH/s.
- Enhanced sweep mode with repeated sampling (`--sweep-repeats`) and median aggregation.
- Added automatic knee detection and thread recommendation (`--sweep-eff-threshold`).
- Verified enhanced sweep sample: median best at 4 threads ≈ 0.59 MH/s (1s points, repeats=2).
- Added CSV export for sweep analytics (`--sweep-csv <path>`).
- Verified CSV output includes throughput and efficiency columns suitable for plotting.

## 3. Challenges
- **Challenge:** Ensure compatibility with BSV conventions while using modern Rust crates.
  - **Solution:** Used standard Bitcoin-compatible secp256k1 + Base58Check + version byte conventions (0x80 WIF, 0x00 P2PKH).
- **Challenge:** Scale vanity search across cores with minimal synchronization overhead.
  - **Solution:** Used per-thread loops, atomics (`AtomicBool`, `AtomicU64`), and batched attempt counter updates.
- **Challenge:** Distinguish real speed from debug-build speed.
  - **Solution:** Added and validated release-profile run as the baseline for optimization decisions.
- **Challenge:** Benchmark mode initially stopped workers too early.
  - **Solution:** Corrected timer/join control flow so workers run for the full benchmark interval.
- **Challenge:** Full public-key recomputation per attempt was a major bottleneck.
  - **Solution:** Replaced repeated scalar multiplication with rolling secret/public key stepping via secp256k1 tweak operations.
- **Challenge:** Not all “aggressive” compile settings improve runtime in this environment.
  - **Solution:** Kept optimization decisions benchmark-driven and reverted regressive changes.
- **Challenge:** Need rapid insight into multicore scaling efficiency.
  - **Solution:** Added one-command sweep mode that reports total throughput and per-thread efficiency across thread counts.
- **Challenge:** Single-run sweep points can be noisy.
  - **Solution:** Added multi-run median sweep and automatic saturation recommendation based on efficiency threshold.
- **Challenge:** Need persistent artifacts for plotting and cross-run comparisons.
  - **Solution:** Added CSV export with best/knee markers and metadata footer.

## 4. Next Steps
- Add optional output formats (JSON/plain) and reproducible benchmark mode.
- Add unit tests for hash160/Base58Check/WIF/address derivation and prefix matching.
- Evaluate additional speedups: preallocated serialization buffers, thread affinity, and profile-guided optimization.
- Explore next-tier speedups: thread affinity/NUMA pinning, build flags (`RUSTFLAGS`, `lto`, `codegen-units`), and native profiling-guided optimization.
- Use sweep data to identify saturation point and target thread-affinity/NUMA experiments there.
- Add optional CSV export for sweep output for long-run analysis and plotting.
- Add support for testnet prefixes.
- Add file output option with explicit security warning.

## 5. Team Members
- **Gregory J. Ward** — Project owner / CTO
- **GitHub Copilot** — Implementation support

## 6. Resources
- Rust stable toolchain
- Crates: `secp256k1`, `rand`, `rand_chacha`, `sha2`, `ripemd`, `bs58`, `hex`
- Bitcoin/BSV key and Base58Check encoding conventions

## 7. Conclusion
The project has progressed from a basic key generator to a working multicore vanity address finder with measurable throughput and practical CLI controls. It is now a viable foundation for deeper performance engineering toward top-tier vanity mining speed.
