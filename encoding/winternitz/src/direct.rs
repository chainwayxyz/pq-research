//! Direct lookup from a genuine Winternitz opening to independently sampled Lamport labels.
use crate::{
    Key, Pair,
    codec::{Method, Opening, Profile, Signer, small, space},
    hash, random_key, shake, xkey, xor,
};
use anyhow::{Result, bail, ensure};
const DOMAIN: &[u8] = b"PQ-research/direct-lookup/v1";
fn widths(bits: usize) -> [usize; 2] {
    [bits / 2, bits - bits / 2]
}
pub fn table_size(k: usize, bits: usize) -> Result<usize> {
    let p = Profile::new(Method::Direct(k))?;
    ensure!(bits > 0 && bits <= k, "invalid symbol width");
    let r = 1usize << bits;
    Ok(64 * r
        + 32 * (small(&space(&p.counts))? - r)
        + widths(bits)
            .iter()
            .map(|&h| 32 * h * (1 << h))
            .sum::<usize>()
        + 64 * bits)
}
fn rank_field(r: usize) -> [u8; 3] {
    let n = (r as u32).to_be_bytes();
    [n[1], n[2], n[3]]
}
fn opening_key(prefix: &[u8], r: usize, nodes: &[u8]) -> Key {
    xkey(&[prefix, b"W", &rank_field(r), nodes])
}
fn visit(
    chains: &[Vec<Key>],
    counts: &mut [usize],
    i: usize,
    buf: &mut Vec<u8>,
    f: &mut impl FnMut(&[u8]),
) {
    if i == chains.len() {
        f(buf);
        return;
    }
    for d in 0..counts.len() {
        if counts[d] > 0 {
            counts[d] -= 1;
            buf.extend(chains[i][d]);
            visit(chains, counts, i + 1, buf, f);
            buf.truncate(32 * i);
            counts[d] += 1;
        }
    }
}
fn half_pad(prefix: &[u8], side: usize, v: usize, key: &Key, out: &mut [u8]) {
    shake(
        &[prefix, &[side as u8], &(v as u16).to_be_bytes(), key],
        out,
    )
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Dictionary {
    prefix: Vec<u8>,
    bits: usize,
    rows: Vec<u8>,
    halves: [Vec<u8>; 2],
    pub locks: Vec<Pair>,
}
impl Dictionary {
    pub fn generate(s: &Signer, bits: usize) -> Result<Self> {
        let Method::Direct(k) = s.profile.method else {
            bail!("direct profile required")
        };
        let expected = table_size(k, bits)?;
        let ctx = random_key();
        let mut prefix = [DOMAIN, &[k as u8], &ctx].concat();
        if bits != k {
            prefix.extend([b'/', bits as u8]);
        }
        let widths = widths(bits);
        let tokens = widths.map(|h| (0..1 << h).map(|_| random_key()).collect::<Vec<_>>());
        let labels: Vec<Pair> = (0..bits).map(|_| [random_key(), random_key()]).collect();
        let halves = std::array::from_fn(|side| {
            let h = widths[side];
            let start = if side == 0 { 0 } else { widths[0] };
            let mut t = vec![];
            for (v, key) in tokens[side].iter().enumerate() {
                let mut row = vec![0; 32 * h];
                half_pad(&prefix, side, v, key, &mut row);
                for (j, dest) in row.as_chunks_mut::<32>().0.iter_mut().enumerate() {
                    for (x, y) in dest
                        .iter_mut()
                        .zip(labels[start + j][(v >> (h - 1 - j)) & 1])
                    {
                        *x ^= y;
                    }
                }
                t.extend(row);
            }
            t
        });
        let limit = 1 << bits;
        let aliases = small(&space(&s.profile.counts))? - limit;
        // A surplus placement can unlock exactly the canonical row for its semantic value.
        let mut canonical = Vec::with_capacity(aliases.min(limit));
        let mut rows = Vec::with_capacity(limit * 64 + aliases * 32);
        let mut r = 0;
        visit(
            &s.chains,
            &mut s.profile.counts.clone(),
            0,
            &mut Vec::with_capacity(32 * s.profile.n),
            &mut |nodes| {
                let v = r % limit;
                let key = opening_key(&prefix, r, nodes);
                if r < limit {
                    let mut pad = [0; 64];
                    shake(&[&prefix, b"K", &rank_field(v), &key], &mut pad);
                    let hi = v >> widths[1];
                    let lo = v % tokens[1].len();
                    rows.extend(
                        pad.into_iter()
                            .zip(tokens[0][hi].into_iter().chain(tokens[1][lo]))
                            .map(|(a, b)| a ^ b),
                    );
                    if v < aliases {
                        canonical.push(key);
                    }
                } else {
                    rows.extend(xor(key, canonical[v]));
                }
                r += 1;
            },
        );
        let locks = labels
            .iter()
            .map(|pair| pair.map(|l| hash(&[&l])))
            .collect();
        let dict = Self {
            prefix,
            bits,
            rows,
            halves,
            locks,
        };
        ensure!(
            dict.bytes() == expected,
            "direct dictionary length mismatch"
        );
        Ok(dict)
    }
    pub fn bytes(&self) -> usize {
        self.rows.len() + self.halves.iter().map(Vec::len).sum::<usize>() + 64 * self.locks.len()
    }
    pub fn recover(&self, op: &Opening) -> Result<Vec<Key>> {
        let r = small(&op.rank)?;
        let limit = 1 << self.bits;
        let v = r % limit;
        let nodes = op.suffix.iter().flat_map(|row| row[0]).collect::<Vec<_>>();
        let mut key = opening_key(&self.prefix, r, &nodes);
        if r >= limit {
            let offset = 64 * limit + 32 * (r - limit);
            key = xor(
                key,
                self.rows
                    .get(offset..offset + 32)
                    .ok_or_else(|| anyhow::anyhow!("invalid raw rank"))?
                    .try_into()?,
            );
        }
        let mut tokens = [0; 64];
        shake(&[&self.prefix, b"K", &rank_field(v), &key], &mut tokens);
        for (x, &y) in tokens.iter_mut().zip(&self.rows[64 * v..]) {
            *x ^= y;
        }
        let widths = widths(self.bits);
        let mut active = vec![];
        for (side, value) in [v >> widths[1], v % (1 << widths[1])]
            .into_iter()
            .enumerate()
        {
            let bytes = 32 * widths[side];
            let mut pad = vec![0; bytes];
            half_pad(
                &self.prefix,
                side,
                value,
                tokens[32 * side..32 * (side + 1)].try_into()?,
                &mut pad,
            );
            for (a, &b) in pad.iter_mut().zip(&self.halves[side][bytes * value..]) {
                *a ^= b;
            }
            for l in pad.as_chunks::<32>().0 {
                let i = active.len();
                ensure!(
                    hash(&[l]) == self.locks[i][v >> (self.bits - 1 - i) & 1],
                    "incorrect direct label"
                );
                active.push(*l);
            }
        }
        Ok(active)
    }
}
/// Conditional one-time component bound from direct-lookup.md at 2^log_q queries.
pub fn query_bound(plan: &crate::plan::Plan, copies: usize, log_q: u32) -> Result<f64> {
    ensure!(copies > 0, "zero copies");
    let (mut n, mut l, mut contexts, mut checks) = (0f64, 0f64, 0f64, 0usize);
    for input in plan.iter().flatten() {
        let p = Profile::new(input.method)?;
        ensure!(
            matches!(p.method, Method::Direct(_)),
            "direct profiles required"
        );
        n += (p.n * (p.last() + 1) * input.slots.len()) as f64;
        checks = checks.max(p.n * p.last());
        for s in &input.slots {
            l += 2. * s.bits as f64 * copies as f64;
            contexts += copies as f64;
        }
    }
    let d = 2f64.powi(256);
    let q = 2f64.powf(log_q as f64) + (checks + 2) as f64;
    let pairs = |v: f64| v * (v - 1.) / 2.;
    Ok(((pairs(n + 2. * l) + pairs(contexts)) / d
        + 4. * q * ((n + l + 2.) / d).sqrt()
        + (2. * q + 1.).powi(2) * (n + l) / d)
        .min(1.))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::open;
    use num_bigint::BigUint;

    #[test]
    fn damaged_canonical_alias_and_half_rows_reject() -> Result<()> {
        let profile = Profile::new(Method::Direct(8))?;
        let signer = Signer::new(profile.clone());
        let mut dict = Dictionary::generate(&signer, 8)?;
        for rank in [0usize, 256] {
            let (mask, digits) = profile.encode(BigUint::from(rank))?;
            let witness = signer.witness(mask, &digits, false);
            let opening = open(&profile, &signer.ends, &witness, false)?;
            let row = if rank == 0 { 0 } else { 64 * 256 };
            dict.rows[row] ^= 1;
            assert!(dict.recover(&opening).is_err());
            dict.rows[row] ^= 1;
            dict.halves[0][0] ^= 1;
            assert!(dict.recover(&opening).is_err());
            dict.halves[0][0] ^= 1;
            assert_eq!(dict.recover(&opening)?.len(), 8);
        }
        Ok(())
    }
}
