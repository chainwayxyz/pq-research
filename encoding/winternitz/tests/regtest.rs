use anyhow::{Context, Result};
use std::{fs, path::PathBuf};
use winternitz::{
    plan::{STANDARD, plan},
    replay::replay,
};

#[test]
#[ignore = "starts Bitcoin Core from CORE_BIN"]
fn combine_confirmed_labels_across_transactions() -> Result<()> {
    let bin = PathBuf::from(
        std::env::var_os("CORE_BIN")
            .context("set CORE_BIN to the Bitcoin Core binary directory")?,
    );
    let tmp = tempfile::tempdir()?;
    let proof: Vec<_> = (0..2341).map(|i| i as u8).collect();
    let recovered = tmp.path().join("recovered");
    let labels = tmp.path().join("labels");
    let groups = plan(proof.len(), "25".parse()?, STANDARD)?;
    let result = replay(
        &bin,
        &proof,
        &groups,
        false,
        Some(&recovered),
        Some(&labels),
        true,
    )?;
    assert_eq!(
        (result.txs, result.weight, result.vbytes, result.labels),
        (2, 401719, 100431, 18728)
    );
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
    Ok(())
}
