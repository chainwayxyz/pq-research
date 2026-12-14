use anyhow::{Context, Result};
use num_bigint::BigUint;
use std::{fs, path::PathBuf};
use winternitz::{
    codec::{Method, Profile},
    plan::{STANDARD, payload_size, plan, totals},
    replay::replay,
};

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN"]
fn combine_confirmed_labels_across_transactions() -> Result<()> {
    let proof: Vec<_> = (0..2341).map(|i| i as u8).collect();
    let (wu, vb) = check(&proof, "25", 2)?;
    assert_eq!((wu, vb), (401719, 100431));
    Ok(())
}

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN and evaluates 13 full variable slots"]
fn variable_confirmed_labels_and_four_bit_tail() -> Result<()> {
    let mut proof: Vec<_> = (0..3452).map(|i| i as u8).collect();
    // Exercise the reverse leaf of the first slot, a transaction boundary,
    // and a final slot starting halfway through the last byte.
    let p = Profile::new(Method::Variable)?;
    let mut late = p.encode(BigUint::default())?.1;
    late.rotate_left(230);
    let value = p.decode(0, &late)?;
    for i in 0..p.bits {
        let mask = 1 << (7 - i % 8);
        if value.bit((p.bits - i - 1) as u64) {
            proof[i / 8] |= mask;
        } else {
            proof[i / 8] &= !mask;
        }
    }
    check(&proof, "variable", 2)?;
    Ok(())
}

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN"]
fn strict_confirmed_labels() -> Result<()> {
    let proof: Vec<_> = (0..266).map(|i| (37 * i) as u8).collect();
    check(&proof, "strict", 1)?;
    Ok(())
}

fn check(proof: &[u8], method: &str, txs: usize) -> Result<(usize, usize)> {
    let bin = PathBuf::from(
        std::env::var_os("CORE_BIN")
            .context("set CORE_BIN to the Bitcoin Core binary directory")?,
    );
    let tmp = tempfile::tempdir()?;
    let recovered = tmp.path().join("recovered");
    let labels = tmp.path().join("labels");
    let groups = plan(proof.len(), method.parse()?, STANDARD)?;
    let (_, upper_wu, upper_vb) = totals(&groups);
    let result = replay(
        &bin,
        proof,
        &groups,
        false,
        Some(&recovered),
        Some(&labels),
        true,
    )?;
    let predicted = payload_size(&groups, proof)?;
    assert_eq!(
        (predicted.weight, predicted.vbytes),
        (result.weight, result.vbytes)
    );
    assert_eq!((result.txs, result.labels), (txs, proof.len() * 8));
    assert!(result.weight <= upper_wu && result.vbytes <= upper_vb);
    assert_eq!(fs::read(recovered)?, proof);
    let bytes = fs::read(labels)?;
    let (keys, remainder) = bytes.as_chunks::<32>();
    assert!(remainder.is_empty());
    assert_eq!(keys.len(), proof.len() * 8);
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(
            k[31] & 1,
            proof[i / 8] >> (7 - i % 8) & 1,
            "wire {i} is out of order"
        );
    }
    Ok((result.weight, result.vbytes))
}

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN and verifies all three compact leaves"]
fn all_compact_presentations_and_tail() -> Result<()> {
    let p = Profile::new(Method::Compact)?;
    let mut late = p.encode(BigUint::from(223u8) << 2120usize)?.1;
    late.sort_unstable_by(|a, b| b.cmp(a));
    late.rotate_left(1);
    let value = p.decode(0, &late)?.to_bytes_be();
    // Zero uses the grouped schedule, all ones need the universal
    // schedule, and the final full slot saves weight on the reverse leaf.
    let mut data = vec![0; 268 * 3 + 1];
    data[268..536].fill(255);
    data[804 - value.len()..804].copy_from_slice(&value);
    data[804] = 0xa3;
    for method in ["compact", "compact-strict"] {
        check(&data, method, 1)?;
    }
    Ok(())
}

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN and publishes a two-block proof"]
fn packed_compact_strict_publication() -> Result<()> {
    let bin = PathBuf::from(std::env::var_os("CORE_BIN").context("set CORE_BIN")?);
    let proof: Vec<_> = (0..65104).map(|i| i as u8).collect();
    let plan =
        winternitz::plan::pack_blocks(plan(proof.len(), "compact-strict".parse()?, STANDARD)?)?;
    let result = replay(&bin, &proof, &plan, false, None, None, false)?;
    let predicted = payload_size(&plan, &proof)?;
    assert_eq!(
        (predicted.weight, predicted.vbytes),
        (result.weight, result.vbytes)
    );
    assert_eq!((result.txs, result.labels), (22, 1984));
    assert_eq!((result.weight, result.vbytes), (7_842_754, 1_960_697));
    assert_eq!(result.blocks, 2);
    Ok(())
}

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN and checks all sealed converters"]
fn sealed_confirmed_labels_with_short_tail() -> Result<()> {
    let bin = PathBuf::from(std::env::var_os("CORE_BIN").context("set CORE_BIN")?);
    let proof: Vec<_> = (0..2145).map(|i| (i * 133) as u8).collect();
    let b = winternitz::sealed::Budget::candidate(proof.len())?.unwrap();
    let tmp = tempfile::tempdir()?;
    let recovered = tmp.path().join("recovered");
    let labels = tmp.path().join("labels");
    let result = winternitz::replay::sealed::replay(
        &bin,
        &proof,
        &b,
        Some(&recovered),
        Some(&labels),
        true,
        None,
    )?;
    let (txs, wu, vb) = b.totals();
    assert_eq!(
        (result.txs, result.blocks, result.labels),
        (txs, 3, proof.len() * 8)
    );
    assert!(result.weight <= wu && result.vbytes <= vb && vb < 25 * proof.len());
    assert_eq!(fs::read(recovered)?, proof);
    let bytes = fs::read(labels)?;
    assert_eq!(bytes.len(), proof.len() * 8 * 32);
    for (i, k) in bytes.as_chunks::<32>().0.iter().enumerate() {
        assert_eq!(
            k[31] & 1,
            proof[i / 8] >> (7 - i % 8) & 1,
            "wire {i} is out of order"
        );
    }
    Ok(())
}

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN and authenticates the complete direct dictionary"]
fn sealed_direct_confirmed_labels_across_table_blocks() -> Result<()> {
    let bin = PathBuf::from(std::env::var_os("CORE_BIN").context("set CORE_BIN")?);
    let proof: Vec<_> = (0..268).map(|i| (0xa7 + i * 69) as u8).collect();
    let b = winternitz::sealed::Budget::direct(proof.len())?.unwrap();
    let tmp = tempfile::tempdir()?;
    let receipt = tmp.path().join("receipt");
    let recovered = tmp.path().join("recovered");
    let labels = tmp.path().join("labels");
    let result = winternitz::replay::sealed::replay(
        &bin,
        &proof,
        &b,
        Some(&recovered),
        Some(&labels),
        true,
        Some(&receipt),
    )?;
    let (txs, wu, vb) = b.totals();
    assert_eq!(
        (result.txs, result.blocks, result.labels),
        (txs, 3, proof.len() * 8)
    );
    assert!(result.weight <= wu && result.vbytes <= vb && vb < 25 * proof.len());
    assert_eq!(fs::read(recovered)?, proof);
    assert_eq!(fs::read(receipt.join("proof.bin"))?, proof);
    assert_eq!(
        fs::metadata(receipt.join("paths.bin"))?.len(),
        (2 * 2144 - 161) * 32
    );
    assert!(receipt.join("manifest.json").is_file());
    for i in 0..result.blocks + 2 {
        assert!(receipt.join(format!("{i:04}.block")).is_file());
    }
    // Direct labels are independent full-width keys. The receiver checks
    // their SHA-256 locks instead of encoding the proof in a label bit.
    assert_eq!(fs::metadata(&labels)?.len() as usize, proof.len() * 8 * 32);
    let checker = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../verify_receipt.py");
    let independent = tmp.path().join("independent");
    let verify = || {
        std::process::Command::new("python3")
            .arg(&checker)
            .arg(&receipt)
            .arg("--labels-to")
            .arg(&independent)
            .output()
    };
    let result = verify()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(independent)?, fs::read(labels)?);
    for name in ["proof.bin", "paths.bin", "0002.block"] {
        let path = receipt.join(name);
        let mut bytes = fs::read(&path)?;
        bytes[0] ^= 1;
        fs::write(&path, &bytes)?;
        assert!(!verify()?.status.success(), "accepted a changed {name}");
        bytes[0] ^= 1;
        fs::write(path, bytes)?;
    }
    Ok(())
}
