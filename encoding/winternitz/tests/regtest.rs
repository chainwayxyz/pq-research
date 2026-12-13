use anyhow::{Context, Result};
use num_bigint::BigUint;
use std::{fs, path::PathBuf};
use winternitz::{
    codec::{Method, Profile},
    plan::{STANDARD, plan, totals},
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
