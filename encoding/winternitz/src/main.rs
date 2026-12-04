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
    plan::{BLOCK_BUDGET, Layout, STANDARD, logical_value, plan, totals},
    replay::{Translation, replay},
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
        #[arg(required = true)]
        bytes: Vec<usize>,
        /// mirror, 16/25/47/70/79/101, mixed, d8/d12/d16/d17/d19/d20, 17-19, or 25-47.
        #[arg(long, default_value = "mirror")]
        method: Layout,
        #[arg(long)]
        direct_miner: bool,
        /// Number of copies for the direct dictionary storage and query bound.
        #[arg(long, default_value_t = 1)]
        copies: usize,
    },
    /// Generate the public converter and authenticate the labels for one exact-width slot.
    Convert {
        #[arg(long, default_value = "101")]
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
        /// mirror, 16/25/47/70/79/101, mixed, d8/d12/d16/d17/d19/d20, 17-19, or 25-47.
        #[arg(long, default_value = "mirror")]
        method: Layout,
        #[arg(long)]
        direct_miner: bool,
        #[arg(long)]
        recover_to: Option<PathBuf>,
        /// Write every authenticated label in proof order (32 bytes per proof bit).
        #[arg(long)]
        labels_to: Option<PathBuf>,
        /// Evaluate every converter, even when no label output file is requested.
        #[arg(long)]
        all_slots: bool,
    },
}
fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Size {
            bytes,
            method,
            direct_miner,
            copies,
        } => {
            ensure!(copies > 0, "copies must be positive");
            for n in bytes {
                let plan = plan(
                    n,
                    method,
                    if direct_miner { BLOCK_BUDGET } else { STANDARD },
                )?;
                let (tx, wu, vb) = totals(&plan);
                println!(
                    "{n} proof B, {} labels per copy, {tx} Assert tx, {wu} WU, {vb} vB upper budget",
                    8 * n
                );
                if plan
                    .iter()
                    .flatten()
                    .all(|i| matches!(i.method, Method::Direct(_)))
                {
                    let mut public = 0u128;
                    for i in plan.iter().flatten() {
                        let Method::Direct(k) = i.method else {
                            unreachable!()
                        };
                        for s in &i.slots {
                            public += direct::table_size(k, s.bits)? as u128;
                        }
                    }
                    println!(
                        "{} public converter B for {copies} copies, component bound at 2^100 queries {:.7e}",
                        public * copies as u128,
                        direct::query_bound(&plan, copies, 100)?
                    );
                }
            }
        }
        Command::Convert {
            method,
            payload,
            repeats,
        } => {
            ensure!(repeats > 0, "repeats must be positive");
            let profile = Profile::new(method)?;
            let (value, width) = if let Some(path) = payload {
                let data = fs::read(path)?;
                let width = data.len().checked_mul(8).context("payload too long")?;
                ensure!(
                    width > 0 && width <= profile.bits,
                    "input must fit one slot"
                );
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
                    labels.len() == width && logical_value(&opening.rank, method, width)? == value,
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
            direct_miner,
            recover_to,
            labels_to,
            all_slots,
        } => {
            let data = fs::read(&proof)?;
            let plan = plan(
                data.len(),
                method,
                if direct_miner { BLOCK_BUDGET } else { STANDARD },
            )?;
            let r = replay(
                &bin_dir,
                &data,
                &plan,
                direct_miner,
                recover_to.as_deref(),
                labels_to.as_deref(),
                all_slots,
            )?;
            println!(
                "{} proof B, {} Assert tx, {} WU, {} vB, {} publication blocks, {} recovered labels",
                r.bytes, r.txs, r.weight, r.vbytes, r.blocks, r.labels
            );
        }
    }
    Ok(())
}
