//! One 32-byte, one-use opening for up to 13 bits. Each internal row
//! reveals the left child key. XOR with the parent recovers the right.
//! Only the root has lookup tags. Matching tags are hints, never proof.
use crate::{Key, Pair, hash, xor};
use anyhow::{Context, Result, ensure};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha512};

const DOMAIN: &[u8] = b"pq-research/sealed-direct/v2";
pub const BITS: usize = 13;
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
    let tail = bits % BITS;
    let first = (bits / BITS) as u128 * table_len(BITS) as u128
        + if tail == 0 {
            0
        } else {
            table_len(tail) as u128
        };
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
        let mut packet = Vec::with_capacity(32 * self.0.len().div_ceil(BITS));
        for (i, keys) in self.0.chunks(BITS).enumerate() {
            let mut root = [0; 32];
            for (j, pair) in keys.iter().enumerate() {
                let pos = i * BITS + j;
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
        let master = Master::new(16);
        let mut tape = vec![];
        master.table(&ctx, 0, BITS, &mut tape)?;
        master.table(&ctx, BITS, 3, &mut tape)?;
        let packet = master.sign(&[0xac, 0x73])?;
        assert_eq!(packet.len(), 64);
        let (a, b) = tape.split_at(table_len(BITS));
        assert_eq!(
            recover(&ctx, 0, BITS, a, packet[..32].try_into()?)?.0,
            0xac73 >> 3
        );
        assert_eq!(recover(&ctx, BITS, 3, b, packet[32..].try_into()?)?.0, 3);
        assert!(recover(&ctx, 0, BITS, a, packet[32..].try_into()?).is_err());
        let mut corrupted = a.to_vec();
        corrupted[32] ^= 1;
        assert!(recover(&ctx, 0, BITS, &corrupted, packet[..32].try_into()?).is_err());
        assert_eq!(public_bytes(16, 1)?, tape.len() as u128);
        assert_eq!(public_bytes(16, 2)?, tape.len() as u128 + 64 * 16);
        Ok(())
    }
}
