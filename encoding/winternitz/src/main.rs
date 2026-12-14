use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use num_bigint::BigUint;
use std::{
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};
use winternitz::{
    codec::{Method, Profile, Signer, open},
    direct,
    plan::{
        BLOCK_BUDGET, Layout, STANDARD, logical_value, pack_blocks, payload_size, plan,
        publication_blocks, resources, totals,
    },
    replay::{Translation, replay, sealed},
    sealed::{Budget, Inner, lookup},
};

#[derive(Parser)]
#[command(
    about = "Measure a serialized STARK proof as one continuous Winternitz-encoded byte stream"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Count exact proof bytes, standard transactions and signer-size upper budgets.
    Size {
        #[arg(required_unless_present = "payload", conflicts_with = "payload")]
        bytes: Vec<usize>,
        /// Read a local proof file. Sealed release sizes depend on fresh randomness.
        #[arg(long)]
        payload: Option<PathBuf>,
        /// sealed-direct, sealed, compact, compact-strict, variable, strict, mirror, 16/25/47/70/79/101, mixed, d8/d12/d16/d17/d19/d20, 17-19, or 25-47.
        #[arg(long, default_value = "compact")]
        method: String,
        /// Benchmark a single Taproot release instead of the hash-only P2WSH release.
        #[arg(long)]
        taproot_release: bool,
        #[arg(long)]
        direct_miner: bool,
        /// Allow extra standard transactions to reduce the number of publication blocks.
        #[arg(long, conflicts_with = "direct_miner")]
        pack_blocks: bool,
        /// Count chain nodes and price public converter material without generating any keys.
        #[arg(long)]
        details: bool,
        /// Number of verifier copies for storage and the direct dictionary query bound.
        #[arg(long, default_value_t = 1)]
        copies: usize,
    },
    /// Generate the public converter and authenticate the labels for one exact-width slot.
    Convert {
        /// Variable compositions use a final-slot roster for a short payload.
        #[arg(long, default_value = "compact")]
        method: Method,
        #[arg(long)]
        payload: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        repeats: usize,
    },
    /// Mine the proof in a disposable Bitcoin Core regtest and recover it by funded outpoint.
    Replay {
        proof: PathBuf,
        #[arg(long)]
        bin_dir: PathBuf,
        /// sealed-direct, sealed, compact, compact-strict, variable, strict, mirror, 16/25/47/70/79/101, mixed, d8/d12/d16/d17/d19/d20, 17-19, or 25-47.
        #[arg(long, default_value = "compact")]
        method: String,
        /// Benchmark a single Taproot release instead of the hash-only P2WSH release.
        #[arg(long)]
        taproot_release: bool,
        #[arg(long)]
        direct_miner: bool,
        /// Allow extra standard transactions to reduce the number of publication blocks.
        #[arg(long, conflicts_with = "direct_miner")]
        pack_blocks: bool,
        #[arg(long)]
        recover_to: Option<PathBuf>,
        /// Write every authenticated label in proof order (32 bytes per proof bit).
        #[arg(long)]
        labels_to: Option<PathBuf>,
        /// Save a public sealed-direct P2WSH receipt in a new directory.
        #[arg(long, value_name = "DIR")]
        receipt_to: Option<PathBuf>,
        /// Evaluate every converter, even when no label output file is requested.
        #[arg(long)]
        all_slots: bool,
    },
}
fn publication(
    name: &str,
    bytes: usize,
    miner: bool,
    pack: bool,
    taproot: bool,
) -> Result<(Layout, Option<Budget>)> {
    if !matches!(name, "sealed" | "sealed-direct") {
        ensure!(!taproot, "--taproot-release requires a staged method");
        return Ok((name.parse()?, None));
    }
    ensure!(
        !miner && !pack,
        "sealed uses standard commit, reveal and release transactions"
    );
    let budget = if taproot {
        Budget::taproot(bytes, name == "sealed-direct")?
    } else if name == "sealed-direct" {
        Budget::direct(bytes)?
    } else {
        Budget::candidate(bytes)?
    };
    if budget.is_none() {
        println!(
            "using compact-strict for this length to preserve the chain and transaction budgets"
        );
    }
    Ok((Layout::CompactStrict, budget))
}

fn print_sealed(n: usize, b: &Budget, details: bool, copies: u128) -> Result<()> {
    let (tx, wu, vb) = b.totals();
    println!(
        "{n} proof B, {} labels per copy, {tx} publication tx, {wu} WU, {vb} vB upper budget ({:.5} vB/B)",
        n * 8,
        vb as f64 / n as f64
    );
    let release = if b.release_inputs() == 1 {
        "one Taproot input"
    } else {
        "eight P2WSH inputs"
    };
    println!(
        "{} encrypted B, 1 commitment, {} data tx, 1 strict release with {release}",
        b.packet,
        b.carriers.len()
    );
    if details || copies > 1 {
        let size = match &b.inner {
            Inner::Chains(inner) => {
                let r = resources(inner)?;
                println!(
                    "{} inner slots, {} total chain nodes including release, {} mirrored nodes",
                    r.slots, b.nodes, b.original_nodes
                );
                r.bytes_per_copy
                    .checked_mul(copies)
                    .context("converter byte count overflow")?
            }
            Inner::Direct(bits) => {
                let size = lookup::public_bytes(*bits, copies)?;
                println!(
                    "{} direct symbols of up to {} bits, {} release nodes, {} label locks in total, {} mirrored nodes",
                    lookup::count(*bits),
                    lookup::BITS,
                    b.nodes,
                    2 * (*bits as u128) * copies,
                    b.original_nodes
                );
                size
            }
        };
        let unit = if copies == 1 { "copy" } else { "copies" };
        println!("{size} public converter B across {copies} verifier {unit}");
        println!(
            "{} WU commitment, {} WU carriers, {} WU release ceiling",
            b.parent_wu,
            b.carriers.iter().sum::<usize>(),
            b.release_wu
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Size {
            mut bytes,
            payload,
            method,
            taproot_release,
            direct_miner,
            pack_blocks: pack,
            details,
            copies,
        } => {
            ensure!(copies > 0, "copies must be positive");
            let payload = payload.map(fs::read).transpose()?;
            if let Some(data) = &payload {
                bytes.push(data.len());
            }
            for n in bytes {
                let (method, staged) =
                    publication(&method, n, direct_miner, pack, taproot_release)?;
                if let Some(b) = staged {
                    print_sealed(n, &b, details, copies as u128)?;
                    continue;
                }
                let plan = plan(
                    n,
                    method,
                    if direct_miner { BLOCK_BUDGET } else { STANDARD },
                )?;
                let plan = if pack { pack_blocks(plan)? } else { plan };
                let (tx, wu, vb) = totals(&plan);
                if pack {
                    println!(
                        "{} publication blocks at upper weights in proof order",
                        publication_blocks(&plan)
                    );
                }
                println!(
                    "{n} proof B, {} labels per copy, {tx} Assert tx, {wu} WU, {vb} vB upper budget ({:.5} vB/B)",
                    8 * n,
                    vb as f64 / n as f64
                );
                if let Some(data) = &payload {
                    let actual = payload_size(&plan, data)?;
                    println!(
                        "{} WU, {} vB for this payload ({:.5} vB/B)",
                        actual.weight,
                        actual.vbytes,
                        actual.vbytes as f64 / n as f64
                    );
                    if details && actual.grouped + actual.forward + actual.reversed > 0 {
                        println!(
                            "{} grouped, {} universal forward, {} universal reversed compact inputs",
                            actual.grouped, actual.forward, actual.reversed
                        );
                    }
                }
                let direct_only = plan
                    .iter()
                    .flatten()
                    .all(|i| matches!(i.method, Method::Direct(_)));
                if details || direct_only || copies > 1 {
                    let r = resources(&plan)?;
                    if details {
                        println!("{} slots, {} chain nodes", r.slots, r.chain_nodes);
                    }
                    let total = r
                        .bytes_per_copy
                        .checked_mul(copies as u128)
                        .context("converter byte count overflow")?;
                    let unit = if copies == 1 { "copy" } else { "copies" };
                    print!("{total} public converter B for {copies} {unit}");
                    if direct_only {
                        print!(
                            ", component bound at 2^100 queries {:.7e}",
                            direct::query_bound(&plan, copies, 100)?
                        );
                    }
                    println!();
                }
            }
        }
        Command::Convert {
            method,
            payload,
            repeats,
        } => {
            ensure!(repeats > 0, "repeats must be positive");
            let mut profile = Profile::new(method)?;
            let (value, width) = if let Some(path) = payload {
                let data = fs::read(path)?;
                let width = data.len().checked_mul(8).context("payload too long")?;
                ensure!(
                    width > 0 && width <= profile.bits,
                    "input must fit one slot"
                );
                if method.variable() {
                    let layout = match method {
                        Method::Compact => Layout::Compact,
                        Method::CompactStrict => Layout::CompactStrict,
                        Method::Strict => Layout::Strict,
                        _ => Layout::Variable,
                    };
                    let input = plan(data.len(), layout, STANDARD)?;
                    // A multi-slot legacy fallback can be cheaper for the
                    // strict layout. This command measures a single slot.
                    if input.len() == 1 && input[0].len() == 1 {
                        profile = Profile::new(input[0][0].method)?;
                    }
                }
                (BigUint::from_bytes_be(&data), width)
            } else {
                let data: Vec<u8> = (0..profile.bits.div_ceil(8))
                    .map(|i| (37 * i) as u8)
                    .collect();
                (
                    BigUint::from_bytes_be(&data) % (BigUint::from(1u8) << profile.bits),
                    profile.bits,
                )
            };
            let mut times = vec![];
            let mut eval = vec![];
            let mut bytes = 0;
            for _ in 0..repeats {
                let signer = Signer::new(profile.clone());
                let ends = signer.ends.clone();
                let t = Instant::now();
                let conv = Translation::generate(&signer, width)?;
                times.push(t.elapsed());
                bytes = conv.bytes();
                let (w, rev) = signer.sign(value.clone(), width, true)?;
                let t = Instant::now();
                let opening = open(&profile, &ends, &w, rev)?;
                let labels = conv.recover(&opening)?;
                eval.push(t.elapsed());
                ensure!(
                    labels.len() == width
                        && logical_value(&opening.rank, profile.method, width)? == value,
                    "converter disagrees"
                );
            }
            let median = |mut values: Vec<Duration>| {
                values.sort();
                (values[(values.len() - 1) / 2].as_secs_f64()
                    + values[values.len() / 2].as_secs_f64())
                    / 2.
            };
            println!(
                "{width} proof bits, {width} active labels, {bytes} public converter B; median {:.6} s setup / {:.6} s evaluation ({repeats} runs)",
                median(times),
                median(eval)
            );
        }
        Command::Replay {
            proof,
            bin_dir,
            method,
            taproot_release,
            direct_miner,
            pack_blocks: pack,
            recover_to,
            labels_to,
            receipt_to,
            all_slots,
        } => {
            let data = fs::read(&proof)?;
            let (method, staged) =
                publication(&method, data.len(), direct_miner, pack, taproot_release)?;
            let sealed = staged.is_some();
            ensure!(
                sealed || receipt_to.is_none(),
                "--receipt-to requires an active sealed-direct plan"
            );
            let r = if let Some(b) = staged {
                let result = sealed::replay(
                    &bin_dir,
                    &data,
                    &b,
                    recover_to.as_deref(),
                    labels_to.as_deref(),
                    all_slots,
                    receipt_to.as_deref(),
                )?;
                let (tx, wu, vb) = b.totals();
                ensure!(
                    result.txs == tx && result.weight <= wu && result.vbytes <= vb,
                    "publication exceeds sealed budget"
                );
                result
            } else {
                let plan = plan(
                    data.len(),
                    method,
                    if direct_miner { BLOCK_BUDGET } else { STANDARD },
                )?;
                let plan = if pack { pack_blocks(plan)? } else { plan };
                replay(
                    &bin_dir,
                    &data,
                    &plan,
                    direct_miner,
                    recover_to.as_deref(),
                    labels_to.as_deref(),
                    all_slots,
                )?
            };
            let phase = if sealed { "publication" } else { "Assert" };
            println!(
                "{} proof B, {} {phase} tx, {} WU, {} vB ({:.5} vB/B), {} publication blocks, {} recovered labels",
                r.bytes,
                r.txs,
                r.weight,
                r.vbytes,
                r.vbytes as f64 / r.bytes as f64,
                r.blocks,
                r.labels
            );
        }
    }
    Ok(())
}
