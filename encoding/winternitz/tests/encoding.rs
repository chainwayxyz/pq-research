use anyhow::Result;
use num_bigint::BigUint as Big;
use std::str::FromStr;
use winternitz::{
    codec::{Method, Profile, Signer, open, small, space},
    converter::Converter,
    direct::{Dictionary, query_bound},
    hash,
    plan::{Assembler, Layout, STANDARD, Slot, logical_value, plan, totals},
    replay::Translation,
};
#[test]
fn measured_transaction_budgets() -> Result<()> {
    for (n, tx, wu, vb) in [
        (3024, 1, 383242, 95811),
        (31544, 11, 0, 999743),
        (65104, 22, 8256139, 2064046),
        (80000, 27, 10140430, 2535121),
        (81920, 28, 10383288, 2595836),
    ] {
        let p = plan(n, Layout::Mirror, STANDARD)?;
        let (txs, w, v) = totals(&p);
        assert_eq!((txs, v), (tx, vb));
        if wu != 0 {
            assert_eq!(w, wu);
        }
        assert_eq!(
            p.iter()
                .flatten()
                .flat_map(|i| &i.slots)
                .map(|s| s.bits)
                .sum::<usize>(),
            8 * n
        );
    }
    for (method, n, vb) in [
        ("16", 2220, 99694),
        ("25", 2340, 99522),
        ("47", 2684, 99585),
        ("70", 2812, 98107),
        ("79", 2904, 97302),
        ("mixed", 2380, 99190),
        ("d8", 7944, 769213),
        ("d19", 13995, 982691),
        ("d20", 13995, 979911),
        ("25-47", 24258, 998423),
        ("17-19", 13995, 998977),
    ] {
        assert_eq!(
            totals(&plan(n, Layout::from_str(method)?, STANDARD)?).2,
            vb,
            "{method}"
        );
    }
    Ok(())
}
#[test]
fn no_padding_even_across_transactions() -> Result<()> {
    for layout in [
        "compact",
        "compact-strict",
        "variable",
        "strict",
        "mirror",
        "25",
        "mixed",
        "d17",
        "d19",
        "d20",
    ] {
        for n in [
            1, 2, 3, 20, 251, 252, 253, 267, 268, 269, 3024, 3025, 3216, 3217,
        ] {
            let mut bytes: Vec<_> = (0..n).map(|i| (i * 173) as u8).collect();
            bytes[n - 1] = 0;
            let ps = plan(n, layout.parse()?, STANDARD)?;
            let mut stream = Assembler::new(n)?;
            for i in ps.iter().rev().flatten() {
                for &slot in i.slots.iter().rev() {
                    stream.insert(slot, slot.read(&bytes)?)?;
                }
            }
            assert_eq!(stream.finish()?, bytes);
        }
    }
    let mut out = Assembler::new(1)?;
    let s = Slot { start: 0, bits: 5 };
    out.insert(s, Big::from(0u8))?;
    assert!(out.insert(s, Big::from(0u8)).is_err());
    assert!(out.finish().is_err());
    let mut out = Assembler::new(1)?;
    out.insert(s, Big::from(1u8))?;
    out.insert(Slot { start: 3, bits: 5 }, Big::from(2u8))?;
    assert!(out.finish().is_err());
    assert!(logical_value(&Big::from(256u16), Method::Radix(101), 8).is_err());
    Ok(())
}
#[test]
fn dense_openings_and_independent_labels() -> Result<()> {
    for (m, bytes, expected) in [
        ("16", 20, 1_154_816),
        ("25", 20, 1_289_376),
        ("mixed", 20, 14_094_176),
        ("25", 3, 0),
    ] {
        let p = Profile::new(m.parse()?)?;
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let value = Big::from_bytes_be(&(0..bytes).map(|i| (i * 37) as u8).collect::<Vec<_>>());
        let c = Translation::generate(&signer, 8 * bytes)?;
        assert_eq!(Converter::public_bytes(&p, 8 * bytes)?, c.bytes());
        if expected != 0 {
            assert_eq!(c.bytes(), expected, "{m}");
        }
        let (witness, r) = signer.sign(value.clone(), 8 * bytes, false)?;
        let op = open(&p, &ends, &witness, r)?;
        assert_eq!(op.rank, value);
        let labels = c.recover(&op)?;
        assert_eq!(labels.len(), 8 * bytes);
        for (j, k) in labels.iter().enumerate() {
            assert_eq!(k[31] & 1, u8::from(value.bit((8 * bytes - 1 - j) as u64)));
        }
        let mut bad = witness.clone();
        bad[1].pop();
        assert!(open(&p, &ends, &bad, r).is_err());
        let other = Signer::new(p.clone());
        let alt = other.ends.clone();
        let (w, r) = other.sign(value, 8 * bytes, false)?;
        assert!(c.recover(&open(&p, &alt, &w, r)?).is_err());
    }
    Ok(())
}
#[test]
fn payload_order_and_aliases() -> Result<()> {
    let p = Profile::new(Method::Direct(8))?;
    let signer = Signer::new(p.clone());
    let bits = 5;
    let d = Dictionary::generate(&signer, bits)?;
    let mut by_value = std::collections::HashMap::new();
    for r in 0..small(&space(&p.counts))? {
        let rank = Big::from(r);
        let (m, digits) = p.encode(rank.clone())?;
        assert_eq!(p.decode(m, &digits)?, rank);
        let suffix = signer
            .chains
            .iter()
            .zip(&digits)
            .map(|(row, &v)| row[v..].to_vec())
            .collect();
        let value = r % (1 << bits);
        let labels = d.recover(&winternitz::codec::Opening {
            digits,
            suffix,
            rank,
        })?;
        for (i, k) in labels.iter().enumerate() {
            let b = (value >> (bits - 1 - i)) & 1;
            assert_eq!(hash(&[k]), d.locks[i][b]);
            assert_ne!(hash(&[k]), d.locks[i][1 - b]);
        }
        assert_eq!(
            by_value.entry(value).or_insert_with(|| labels.clone()),
            &labels
        );
    }
    assert!(query_bound(&plan(13995, Layout::MixedDirect, STANDARD)?, 1, 100)? < 0.000013);
    Ok(())
}
#[test]
fn mirrored_orientation_and_fixed_width_recovery() -> Result<()> {
    let p = Profile::new(Method::Radix(101))?;
    for value in [Big::from(0u8), (Big::from(1u8) << 2016) - 1u8] {
        let s = Signer::new(p.clone());
        let ends = s.ends.clone();
        let (w, r) = s.sign(value.clone(), 2016, true)?;
        assert_eq!(open(&p, &ends, &w, r)?.rank, value);
    }
    Ok(())
}
