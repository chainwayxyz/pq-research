//! One 32-byte, one-use opening for up to 14 bits. Each internal row
//! reveals the left child key. XOR with the parent recovers the right.
//! Only the root has lookup tags. Matching tags are hints, never proof.
use crate::{Key, Pair, hash, xor};
use anyhow::{Context, Result, ensure};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha512};

const DOMAIN: &[u8] = b"pq-research/sealed-direct/v3";
pub const BITS: usize = 14;
pub(crate) const GROUP: usize = 40;

/// Three independent 32-byte openings cover exactly five proof bytes.
/// For a short group use the fewest openings that fit and balance their
/// widths. This minimizes table size without padding the last symbol.
pub fn count(bits: usize) -> usize {
    (bits / GROUP) * 3 + (bits % GROUP).div_ceil(BITS)
}

pub(crate) fn positions(bits: usize) -> impl Iterator<Item = (usize, usize)> {
    (0..bits).step_by(GROUP).flat_map(move |base| {
        let length = GROUP.min(bits - base);
        let n = length.div_ceil(BITS);
        let mut at = base;
        (0..n).map(move |i| {
            let start = at;
            let width = length / n + usize::from(i < length % n);
            at += width;
            (start, width)
        })
    })
}

// One byte narrows the candidates by a factor of 256 on average.
// A match only saves lookup work. Each candidate must pass every lock.
const TAG: usize = 1;

const fn subtree(bits: usize) -> usize {
    if bits == 1 {
        64 // Two independent label locks.
    } else {
        subtree(bits / 2) + subtree(bits - bits / 2) + (32 << bits)
    }
}

pub(crate) const fn table_len(bits: usize) -> usize {
    subtree(bits) + if bits == 1 { 0 } else { TAG << bits }
}

/// Each additional verifier copy shares the master dictionary and gets
/// independent domain-separated labels and two new 32-byte locks per bit.
pub fn public_bytes(bits: usize, copies: u128) -> Result<u128> {
    ensure!(bits > 0 && copies > 0, "empty direct setup");
    let group = |n| {
        positions(n)
            .map(|(_, width)| table_len(width) as u128)
            .sum::<u128>()
    };
    let first = (bits / GROUP) as u128 * group(GROUP) + group(bits % GROUP);
    (copies - 1)
        .checked_mul(64 * bits as u128)
        .and_then(|more| more.checked_add(first))
        .context("direct converter size overflow")
}

fn row(ctx: &Key, start: usize, bits: usize, key: &Key) -> (Key, [u8; TAG]) {
    let mut h = Sha512::new();
    h.update(DOMAIN);
    h.update(b"/row");
    h.update(ctx);
    h.update((start as u64).to_be_bytes());
    h.update([bits as u8]);
    h.update(key);
    let out = h.finalize();
    (
        out[..32].try_into().unwrap(),
        out[32..32 + TAG].try_into().unwrap(),
    )
}

fn label(ctx: &Key, position: usize, choice: usize, copy: u64, key: &Key) -> Key {
    let mut h = Sha512::new();
    h.update(DOMAIN);
    h.update(b"/label");
    h.update(ctx);
    h.update((position as u64).to_be_bytes());
    h.update([choice as u8]);
    h.update(copy.to_be_bytes());
    h.update(key);
    h.finalize()[..32].try_into().unwrap()
}

/// Private state is linear in the number of wires. It is consumed once
/// after setup, before the encrypted packet is submitted to Bitcoin.
pub(crate) struct Master(Vec<Pair>);

impl Master {
    pub fn new(bits: usize) -> Self {
        let mut keys = vec![[[0; 32]; 2]; bits];
        OsRng.fill_bytes(keys.as_flattened_mut().as_flattened_mut());
        Self(keys)
    }

    /// Commit the ordered public locks separately so a small receipt can
    /// authenticate all active labels without shipping the dictionary.
    pub fn lock_digest(&self, ctx: &Key) -> [u8; 64] {
        let mut locks = Sha512::new();
        for (pos, pair) in self.0.iter().enumerate() {
            for (choice, k) in pair.iter().enumerate() {
                locks.update(hash(&[&label(ctx, pos, choice, 0, k)]));
            }
        }
        locks.finalize().into()
    }

    pub fn table(&self, ctx: &Key, start: usize, bits: usize, out: &mut Vec<u8>) -> Result<()> {
        ensure!((1..=BITS).contains(&bits), "invalid direct width");
        let keys = self
            .0
            .get(start..start + bits)
            .context("missing direct keys")?;
        let at = out.len();
        build(ctx, start, keys, true, out);
        ensure!(
            out.len() - at == table_len(bits),
            "incorrect direct table length"
        );
        Ok(())
    }

    pub fn sign(self, proof: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            proof.len().checked_mul(8) == Some(self.0.len()),
            "incorrect direct proof length"
        );
        let mut packet = Vec::with_capacity(32 * count(self.0.len()));
        for (start, width) in positions(self.0.len()) {
            let keys = &self.0[start..start + width];
            let mut root = [0; 32];
            for (j, pair) in keys.iter().enumerate() {
                let pos = start + j;
                let choice = (proof[pos / 8] >> (7 - pos % 8)) & 1;
                root = xor(root, pair[choice as usize]);
            }
            packet.extend(root);
        }
        Ok(packet)
    }
}

/// Postorder layout. A leaf has its two locks. An internal node has one
/// masked 32-byte left key per value. The root appends a flat tag index.
fn build(ctx: &Key, start: usize, keys: &[Pair], root: bool, out: &mut Vec<u8>) -> Vec<Key> {
    let bits = keys.len();
    if bits == 1 {
        for (b, k) in keys[0].iter().enumerate() {
            out.extend(hash(&[&label(ctx, start, b, 0, k)]));
        }
        return keys[0].to_vec();
    }
    let mid = bits / 2;
    let left = build(ctx, start, &keys[..mid], false, out);
    let right = build(ctx, start + mid, &keys[mid..], false, out);
    let mut values = Vec::with_capacity(if root { 0 } else { 1 << bits });
    let mut index = Vec::with_capacity(if root { TAG << bits } else { 0 });
    for a in left {
        for &b in &right {
            let secret = xor(a, b);
            let (pad, tag) = row(ctx, start, bits, &secret);
            out.extend(xor(pad, a));
            if root {
                index.extend(tag);
            } else {
                values.push(secret);
            }
        }
    }
    out.extend(index);
    values
}

/// After recovery, copy just the public masks for the selected rows and
/// the opposite public lock at each leaf. The order is root, left, right.
pub(crate) fn record(table: &[u8], bits: usize, value: usize, out: &mut Vec<u8>) {
    if bits == 1 {
        let at = 32 * (1 - value);
        out.extend_from_slice(&table[at..at + 32]);
        return;
    }
    let lo = bits / 2;
    let hi = bits - lo;
    let (left, rest) = table.split_at(subtree(lo));
    let (right, rows) = rest.split_at(subtree(hi));
    out.extend_from_slice(&rows[32 * value..32 * (value + 1)]);
    record(left, lo, value >> hi, out);
    record(right, hi, value % (1 << hi), out);
}

struct Node<'a> {
    ctx: &'a Key,
    start: usize,
    bits: usize,
    table: &'a [u8],
}

impl Node<'_> {
    fn recover(&self, value: usize, key: Key, labels: &mut Vec<Key>) -> bool {
        if self.bits == 1 {
            let l = label(self.ctx, self.start, value, 0, &key);
            if self.table[32 * value..32 * (value + 1)] != hash(&[&l]) {
                return false;
            }
            labels.push(l);
            return true;
        }
        let lo = self.bits / 2;
        let hi = self.bits - lo;
        let (left, rest) = self.table.split_at(subtree(lo));
        let (right, rows) = rest.split_at(subtree(hi));
        let mask = rows[32 * value..32 * (value + 1)].try_into().unwrap();
        let a = xor(mask, row(self.ctx, self.start, self.bits, &key).0);
        let b = xor(a, key);
        let l = Node {
            ctx: self.ctx,
            start: self.start,
            bits: lo,
            table: left,
        };
        let r = Node {
            ctx: self.ctx,
            start: self.start + lo,
            bits: hi,
            table: right,
        };
        l.recover(value >> hi, a, labels) && r.recover(value % (1 << hi), b, labels)
    }
}

/// A root can only be accepted if every leaf in the claimed row passes
/// its own lock. Check all tag hits and fail closed on ambiguity.
pub(crate) fn recover(
    ctx: &Key,
    start: usize,
    bits: usize,
    table: &[u8],
    token: &Key,
) -> Result<(usize, Vec<Key>)> {
    ensure!(
        (1..=BITS).contains(&bits) && table.len() == table_len(bits),
        "invalid direct table"
    );
    let (body, tags) = table.split_at(subtree(bits));
    let tree = Node {
        ctx,
        start,
        bits,
        table: body,
    };
    let tag = row(ctx, start, bits, token).1;
    let mut accepted = None;
    for v in 0..1 << bits {
        if bits > 1 && tags[v * TAG..(v + 1) * TAG] != tag {
            continue;
        }
        let mut labels = Vec::with_capacity(bits);
        if tree.recover(v, *token, &mut labels) {
            ensure!(accepted.is_none(), "ambiguous direct opening");
            accepted = Some((v, labels));
        }
    }
    accepted.context("no authenticated direct opening")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_symbol_recovers_even_when_tags_collide() -> Result<()> {
        let ctx = [7; 32];
        for width in 1..=BITS {
            let master = Master::new(width);
            let mut tape = vec![];
            master.table(&ctx, 0, width, &mut tape)?;
            let mut secret = [0; 32];
            for v in 0..1 << width {
                let mut expected = vec![];
                secret = [0; 32];
                for (i, pair) in master.0.iter().enumerate() {
                    let b = (v >> (width - i - 1)) & 1;
                    secret = xor(secret, pair[b]);
                    expected.push(label(&ctx, i, b, 0, &pair[b]));
                }
                let decoded = recover(&ctx, 0, width, &tape, &secret)?;
                assert_eq!(decoded, (v, expected));
            }
            assert!(recover(&[8; 32], 0, width, &tape, &secret).is_err());
            assert!(recover(&ctx, 1, width, &tape, &secret).is_err());
            assert!(recover(&ctx, 0, width, &tape[1..], &secret).is_err());
            if width > 1 {
                let n = tape.len();
                tape.copy_within(n - TAG..n, subtree(width));
                assert_eq!(recover(&ctx, 0, width, &tape, &secret)?.0, (1 << width) - 1);
                tape[subtree(width) - 1] ^= 1;
                assert!(recover(&ctx, 0, width, &tape, &secret).is_err());
            }
            secret[0] ^= 1;
            assert!(recover(&ctx, 0, width, &tape, &secret).is_err());
        }
        Ok(())
    }

    #[test]
    fn ambiguous_openings_fail_even_if_both_label_paths_authenticate() -> Result<()> {
        let ctx = [4; 32];
        // A deliberately malformed setup repeats a left master key.
        let master = Master(vec![[[5; 32]; 2], [[7; 32], [9; 32]]]);
        let mut tape = vec![];
        master.table(&ctx, 0, 2, &mut tape)?;
        let err = recover(&ctx, 0, 2, &tape, &xor([5; 32], [7; 32])).unwrap_err();
        assert_eq!(err.to_string(), "ambiguous direct opening");
        Ok(())
    }

    #[test]
    fn direct_uses_one_master_across_a_non_byte_boundary() -> Result<()> {
        let ctx = [4; 32];
        let proof = [0xac, 0x73, 0x91, 0x9a, 0x75, 0x05];
        let bits = proof.len() * 8;
        let master = Master::new(bits);
        let mut tape = vec![];
        for (pos, width) in positions(bits) {
            master.table(&ctx, pos, width, &mut tape)?;
        }
        let packet = master.sign(&proof)?;
        assert_eq!(
            positions(bits).collect::<Vec<_>>(),
            [(0, 14), (14, 13), (27, 13), (40, 8)]
        );
        assert_eq!(packet.len(), 4 * 32);
        let mut out = vec![];
        let mut rest = tape.as_slice();
        for ((pos, width), token) in positions(bits).zip(packet.as_chunks::<32>().0) {
            let (t, next) = rest.split_at(table_len(width));
            rest = next;
            let (rank, labels) = recover(&ctx, pos, width, t, token)?;
            assert_eq!(labels.len(), width);
            for j in (0..width).rev() {
                out.push((rank >> j) & 1);
            }
        }
        assert!(rest.is_empty());
        for (i, v) in out.into_iter().enumerate() {
            assert_eq!(v, (proof[i / 8] >> (7 - i % 8)) as usize & 1);
        }
        let first = &tape[..table_len(BITS)];
        assert!(recover(&ctx, 0, BITS, first, packet[32..64].try_into()?).is_err());
        let mut corrupted = first.to_vec();
        corrupted[32] ^= 1;
        assert!(recover(&ctx, 0, BITS, &corrupted, packet[..32].try_into()?).is_err());
        assert_eq!(public_bytes(bits, 1)?, tape.len() as u128);
        assert_eq!(
            public_bytes(bits, 2)?,
            tape.len() as u128 + 64 * bits as u128
        );
        Ok(())
    }

    #[test]
    fn match_the_independent_python_reference() -> Result<()> {
        let ctx = std::array::from_fn(|i| i as u8);
        let proof = [0xac, 0x73, 0x91, 0x9a, 0x75];
        let master = Master(
            (0..40)
                .map(|i| {
                    [0u8, 1].map(|choice| hash(&[b"pq-research/lookup-fixture", &[i, choice]]))
                })
                .collect(),
        );
        let mut tape = vec![];
        for (i, width) in positions(40) {
            master.table(&ctx, i, width, &mut tape)?;
        }
        let packet = master.sign(&proof)?;
        let mut labels = vec![];
        let mut body = tape.as_slice();
        for ((i, width), token) in positions(40).zip(packet.as_chunks::<32>().0) {
            let (table, rest) = body.split_at(table_len(width));
            labels.extend(recover(&ctx, i, width, table, token)?.1);
            body = rest;
        }
        assert_eq!(
            hex::encode(hash(&[&tape])),
            "ab46170f170e6679deaba9fccccc7593ceda656184feb1ecf008ef2356259378"
        );
        assert_eq!(
            hex::encode(hash(&[&packet])),
            "eaa5c5f449ebebd77ef6e2c6dbb25b2e12963cb88cbe6605c195a494c8755122"
        );
        assert_eq!(
            hex::encode(hash(&[labels.as_flattened()])),
            "d31fb005b9ee44446b7abf11f30c5dd506248ab80e329e79faaa1da7c098298c"
        );
        Ok(())
    }

    #[test]
    fn group_lengths_cover_every_tail_without_padding() -> Result<()> {
        let expected: &[&[usize]] = &[&[], &[8], &[8, 8], &[12, 12], &[11, 11, 10]];
        for (bytes, &tail) in expected.iter().enumerate() {
            let widths: Vec<_> = positions(bytes * 8).map(|(_, w)| w).collect();
            assert_eq!(widths, tail);
        }
        for bits in 1..=2048 {
            let mut end = 0;
            let mut cost = 0;
            let mut n = 0;
            for (start, width) in positions(bits) {
                assert_eq!(start, end);
                assert!((1..=BITS).contains(&width));
                end += width;
                n += 1;
                cost += table_len(width);
            }
            assert_eq!((end, n), (bits, count(bits)));
            assert_eq!(cost as u128, public_bytes(bits, 1)?);
        }
        Ok(())
    }
}
