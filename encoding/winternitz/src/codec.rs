//! Fixed and variable composition, mixed-stage and direct Winternitz placements.
use crate::{Key, hash, random_key, variable};
use anyhow::{Result, bail, ensure};
use bitcoin::blockdata::constants::MAX_SCRIPT_ELEMENT_SIZE;
use num_bigint::BigUint as Big;
use num_integer::Integer;
use num_traits::{One, ToPrimitive, Zero};
use std::sync::LazyLock;

pub const FIXED: [usize; 3] = [23, 38, 44];
pub const PAIRS: [(usize, usize, usize); 15] = [
    (42, 27, 12),
    (39, 17, 4),
    (39, 15, 20),
    (40, 27, 8),
    (27, 41, 2),
    (33, 41, 2),
    (41, 26, 10),
    (21, 5, 12),
    (31, 37, 2),
    (42, 19, 14),
    (43, 25, 8),
    (43, 34, 6),
    (39, 41, 2),
    (13, 29, 12),
    (11, 33, 4),
];
pub fn stages(mask: usize) -> Vec<usize> {
    let mut v = FIXED.to_vec();
    for (j, &(u, w, d)) in PAIRS.iter().enumerate() {
        let s = if mask >> j & 1 != 0 { d } else { 0 };
        v.extend([u - s, w + s]);
    }
    v
}
pub fn mixed_counts(mask: usize) -> Vec<usize> {
    let mut c = vec![0; 46];
    c[45] = 12;
    for d in stages(mask) {
        c[d] += 1;
    }
    c
}
pub fn choose(n: usize, k: usize) -> Big {
    if k > n {
        return Big::zero();
    }
    let mut v = Big::one();
    for i in 1..=k.min(n - k) {
        v = v * (n + 1 - i) / i;
    }
    v
}
pub fn space(counts: &[usize]) -> Big {
    let mut used = 0;
    let mut v = Big::one();
    for &c in counts {
        used += c;
        v *= choose(used, c);
    }
    v
}
pub static OFFSETS: LazyLock<Vec<Big>> = LazyLock::new(|| {
    let mut factorial = vec![Big::one(); 46];
    for i in 1..=45 {
        factorial[i] = &factorial[i - 1] * i;
    }
    let mut offsets = vec![Big::zero()];
    for m in 0..1 << 15 {
        let denom: Big = mixed_counts(m)
            .iter()
            .filter(|&&c| c > 1)
            .map(|&c| &factorial[c])
            .product();
        offsets.push(offsets.last().unwrap() + &factorial[45] / denom);
    }
    offsets
});
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Method {
    Radix(usize),
    Mixed,
    Direct(usize),
    Variable,
    /// Same codebook with an explicit 32-byte guard on every raw opening.
    Strict,
    Short {
        opened: usize,
        omitted: usize,
        max_steps: usize,
        strict: bool,
    },
    Compact,
    CompactStrict,
    /// Fixed composition including distance one, with raw 32-byte node pins.
    Tail {
        opened: usize,
        omitted: usize,
        max_steps: usize,
        strict: bool,
    },
}
impl Method {
    pub fn variable(self) -> bool {
        matches!(self, Self::Variable | Self::Strict) || self.compact()
    }
    pub fn compact(self) -> bool {
        matches!(self, Self::Compact | Self::CompactStrict)
    }
    pub(crate) fn compact_decoder(self) -> bool {
        self.compact() || matches!(self, Self::Tail { .. })
    }
    pub fn mirrored(self) -> bool {
        self.variable() || self == Self::Radix(101)
    }
    pub(crate) fn gray(self) -> bool {
        self.variable() || matches!(self, Self::Short { .. } | Self::Tail { .. })
    }
    pub(crate) fn guard(self) -> bool {
        !matches!(
            self,
            Self::Variable
                | Self::Compact
                | Self::Short { strict: false, .. }
                | Self::Tail { strict: false, .. }
        )
    }
}

// For distance h (including any normalization step), rank the k-th
// occurrence by k^16 * 2^ceil(h/2). This trades histogram multiplicity
// against hash opcodes using integer arithmetic at 16 WU/bit.
fn priorities(minimum: usize) -> Vec<usize> {
    let mut candidates: Vec<_> = (minimum..=100)
        .flat_map(|h| (1u128..=16).map(move |k| ((k.pow(16) << h.div_ceil(2)), h)))
        .collect();
    candidates.sort_unstable();
    candidates.into_iter().take(308).map(|(_, h)| h).collect()
}
static NORMALIZED: LazyLock<Vec<usize>> = LazyLock::new(|| priorities(2));
static RAW: LazyLock<Vec<usize>> = LazyLock::new(|| priorities(1));
pub(crate) fn distances(max_steps: usize, raw: bool) -> impl Iterator<Item = usize> {
    let options = if raw { &RAW } else { &NORMALIZED };
    options.iter().copied().filter(move |&h| h <= max_steps)
}
impl std::str::FromStr for Method {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let m = if s == "compact" {
            Self::Compact
        } else if s == "compact-strict" {
            Self::CompactStrict
        } else if s == "variable" {
            Self::Variable
        } else if s == "strict" {
            Self::Strict
        } else if s == "mixed" {
            Self::Mixed
        } else if let Some(v) = s.strip_prefix("d") {
            Self::Direct(v.parse()?)
        } else {
            Self::Radix(s.parse()?)
        };
        Profile::new(m)?;
        Ok(m)
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    pub method: Method,
    pub counts: Vec<usize>,
    pub n: usize,
    pub bits: usize,
}
impl Profile {
    pub fn new(method: Method) -> Result<Self> {
        if let Method::Short {
            opened: m,
            omitted: r,
            max_steps,
            ..
        }
        | Method::Tail {
            opened: m,
            omitted: r,
            max_steps,
            ..
        } = method
        {
            ensure!(
                (2..=100).contains(&max_steps)
                    && (1..=RAW.len()).contains(&m)
                    && (1..=382 - m).contains(&r),
                "invalid short roster"
            );
            let raw = matches!(method, Method::Tail { .. });
            let selected: Vec<_> = distances(max_steps, raw)
                .take(m)
                .map(|h| h - usize::from(!raw))
                .collect();
            ensure!(selected.len() == m, "insufficient chain distances");
            let last = *selected.iter().max().unwrap();
            let mut counts = vec![0; last + 1];
            counts[last] = r;
            for d in selected {
                counts[last - d] += 1;
            }
            let bits = space(&counts).bits() as usize - 1;
            return Ok(Self {
                method,
                counts,
                n: m + r,
                bits,
            });
        }
        if method.variable() {
            let c = variable::code(method);
            return Ok(Self {
                method,
                counts: c.counts.clone(),
                n: c.counts.iter().sum(),
                bits: c.bits(),
            });
        }
        let groups: &[(usize, usize)] = match method {
            Method::Radix(16) => &[(2, 10), (3, 5), (21, 1)],
            Method::Radix(25) => &[(1, 15), (2, 7), (3, 2), (14, 1)],
            Method::Radix(47) => &[(1, 27), (2, 17), (3, 2), (18, 1)],
            Method::Radix(70) => &[(1, 39), (2, 22), (3, 8), (21, 1)],
            Method::Radix(79) => &[(1, 32), (2, 20), (3, 14), (4, 11), (5, 1), (29, 1)],
            Method::Radix(101) => &[
                (1, 32),
                (2, 20),
                (3, 12),
                (4, 10),
                (5, 10),
                (6, 6),
                (7, 6),
                (8, 4),
                (74, 1),
            ],
            Method::Direct(8) => &[(1, 4), (2, 1)],
            Method::Direct(12) => &[(1, 5), (3, 1)],
            Method::Direct(16) => &[(1, 4), (2, 1), (4, 1)],
            Method::Direct(17) => &[(1, 6), (4, 1)],
            Method::Direct(19) => &[(1, 7), (3, 1)],
            Method::Direct(20) => &[(1, 7), (4, 1)],
            Method::Mixed => &[],
            _ => bail!("unsupported Winternitz profile {method:?}"),
        };
        let counts = if method == Method::Mixed {
            mixed_counts(0)
        } else {
            groups
                .iter()
                .flat_map(|&(c, n)| std::iter::repeat_n(c, n))
                .collect()
        };
        let bits = match method {
            Method::Direct(k) => k,
            Method::Mixed => 160,
            _ => (space(&counts).bits() as usize - 1) / 8 * 8,
        };
        Ok(Self {
            method,
            n: counts.iter().sum(),
            counts,
            bits,
        })
    }
    pub fn last(&self) -> usize {
        self.counts.len() - 1
    }
    /// The variable profile hashes the raw item once to obtain a full-width
    /// node before checking the remaining distance to the endpoint.
    pub fn prefix(&self) -> usize {
        usize::from(matches!(
            self.method,
            Method::Variable | Method::Strict | Method::Short { .. }
        ))
    }
    /// Item count on the universal leaf. A compact roster also admits
    /// a shorter forward leaf with a different, unambiguous item count.
    pub fn witness_items(&self) -> usize {
        2 * (self.n - self.counts[self.last()])
            + if self.method.variable() {
                variable::code(self.method).shifts
            } else {
                0
            }
    }
    pub fn grouped_items(&self) -> Option<usize> {
        self.method
            .compact()
            .then(|| 2 * (self.n - self.counts[self.last()]) + variable::GROUPED.len())
    }
    pub fn verification_hashes(&self) -> usize {
        self.counts[..self.last()]
            .iter()
            .enumerate()
            .map(|(d, &count)| count * (self.last() + self.prefix() - d))
            .sum::<usize>()
            + if self.method.variable() {
                variable::code(self.method).extra
            } else {
                0
            }
    }
    pub fn width(&self) -> usize {
        self.last().ilog2() as usize + 1
    }
    /// The reflected Gray code flips just one wire between adjacent digits.
    /// Its bit parity is the low bit of the original digit.
    pub fn wire_digit(&self, digit: usize) -> usize {
        if self.method.gray() {
            digit ^ (digit >> 1)
        } else {
            digit
        }
    }
    pub fn groups(&self) -> impl DoubleEndedIterator<Item = (usize, usize)> {
        let mut n = self.n;
        self.counts[..self.last()]
            .iter()
            .map(|&c| {
                let old = n;
                n -= c;
                (old, c)
            })
            .collect::<Vec<_>>()
            .into_iter()
    }
    pub fn decode(&self, mask: usize, digits: &[usize]) -> Result<Big> {
        if self.method.variable() {
            return variable::decode(self, digits);
        }
        let hist = if self.method == Method::Mixed {
            ensure!(mask < 1 << 15, "mixed class");
            mixed_counts(mask)
        } else {
            self.counts.clone()
        };
        let mut got = vec![0; hist.len()];
        for &d in digits {
            ensure!(d < hist.len(), "digit out of range");
            got[d] += 1;
        }
        ensure!(got == hist, "wrong histogram");
        if self.method == Method::Mixed || matches!(self.method, Method::Direct(_)) {
            let mut c = hist;
            let mut ways = space(&c);
            let mut rank = if self.method == Method::Mixed {
                OFFSETS[mask].clone()
            } else {
                Big::zero()
            };
            for (i, &d) in digits.iter().enumerate() {
                let n = self.n - i;
                rank += &ways * c[..d].iter().sum::<usize>() / n;
                ways = ways * c[d] / n;
                c[d] -= 1;
            }
            return Ok(rank);
        }
        let mut pool = digits.to_vec();
        let mut multiplier = Big::one();
        let mut result = Big::zero();
        for (d, (n, c)) in self.groups().enumerate() {
            let mut k = 0;
            for (j, &x) in pool.iter().enumerate() {
                if x == d {
                    k += 1;
                    result += &multiplier * choose(j, k);
                }
            }
            multiplier *= choose(n, c);
            pool.retain(|&x| x != d);
        }
        Ok(result)
    }
    pub fn encode(&self, mut rank: Big) -> Result<(usize, Vec<usize>)> {
        if self.method.variable() {
            return Ok((0, variable::encode(rank, self)?));
        }
        if self.method == Method::Mixed || matches!(self.method, Method::Direct(_)) {
            let (mask, mut c) = if self.method == Method::Mixed {
                ensure!(rank < *OFFSETS.last().unwrap(), "rank outside classes");
                let m = OFFSETS.partition_point(|o| *o <= rank) - 1;
                rank -= &OFFSETS[m];
                (m, mixed_counts(m))
            } else {
                (0, self.counts.clone())
            };
            let mut ways = space(&c);
            ensure!(rank < ways, "rank outside histogram");
            let mut out = vec![];
            for n in (1..=self.n).rev() {
                for (d, count) in c.iter_mut().enumerate() {
                    let branch = &ways * *count / n;
                    if rank < branch {
                        *count -= 1;
                        out.push(d);
                        ways = branch;
                        break;
                    }
                    rank -= branch;
                }
            }
            return Ok((mask, out));
        }
        let mut pool: Vec<_> = (0..self.n).collect();
        let mut digits = vec![self.last(); self.n];
        for (d, (n, c)) in self.groups().enumerate() {
            let (q, mut index) = rank.div_rem(&choose(n, c));
            rank = q;
            let mut end = n;
            for k in (1..=c).rev() {
                end -= 1;
                while choose(end, k) > index {
                    end -= 1;
                }
                index -= choose(end, k);
                digits[pool.remove(end)] = d;
            }
        }
        ensure!(rank.is_zero(), "rank outside histogram");
        Ok((0, digits))
    }
}
pub type Witness = Vec<Vec<u8>>;
pub type Keys = Vec<Vec<Key>>;
pub struct Signer {
    pub profile: Profile,
    pub chains: Keys,
    pub ends: Vec<Key>,
}
pub fn hops(mut node: Key, n: usize) -> Key {
    for _ in 0..n {
        node = hash(&[&node]);
    }
    node
}
impl Signer {
    pub fn new(profile: Profile) -> Self {
        let chains: Keys = (0..profile.n)
            .map(|_| {
                let mut row = vec![random_key()];
                for _ in 0..profile.last() + profile.prefix() {
                    row.push(hash(&[row.last().unwrap()]));
                }
                row
            })
            .collect();
        let ends = chains.iter().map(|r| *r.last().unwrap()).collect();
        Self {
            profile,
            chains,
            ends,
        }
    }
    /// Consuming the signer prevents reuse of this one-time key through the API.
    pub fn sign(self, value: Big, width: usize, mirror: bool) -> Result<(Witness, bool)> {
        self.builder().build(value, width, mirror)
    }
    fn builder(&self) -> WitnessBuilder<'_> {
        WitnessBuilder {
            profile: &self.profile,
            chains: Some(&self.chains),
        }
    }
    #[cfg(test)]
    pub(crate) fn witness(&self, mask: usize, digits: &[usize], reverse: bool) -> Witness {
        self.builder().witness(mask, digits, reverse)
    }
}

// Every signer opening has the same size. A sizing pass uses the real
// selectors and leaf choice with zero placeholders, without creating keys.
pub(crate) fn template(
    p: &Profile,
    value: Big,
    width: usize,
    mirror: bool,
) -> Result<(Witness, bool)> {
    WitnessBuilder {
        profile: p,
        chains: None,
    }
    .build(value, width, mirror)
}
struct WitnessBuilder<'a> {
    profile: &'a Profile,
    chains: Option<&'a Keys>,
}
impl WitnessBuilder<'_> {
    fn node(&self, i: usize, d: usize) -> Vec<u8> {
        self.chains.map_or([0; 32], |rows| rows[i][d]).to_vec()
    }
    fn build(&self, value: Big, width: usize, mirror: bool) -> Result<(Witness, bool)> {
        ensure!(
            width > 0 && width <= self.profile.bits && value.bits() <= width as u64,
            "symbol does not fit"
        );
        let (mask, digits) = self.profile.encode(value)?;
        let fw = self.witness(mask, &digits, false);
        if mirror && self.profile.method.mirrored() {
            let rw = self.witness(mask, &digits, true);
            let cost = |w: &Witness| w.iter().map(Vec::len).sum::<usize>();
            let (best, rev) = if cost(&rw) + 32 < cost(&fw) {
                (rw, true)
            } else {
                (fw, false)
            };
            if self.profile.method.compact()
                && let Some(shifts) = variable::grouped_selectors(self.profile, &digits)?
            {
                let c = variable::code(self.profile.method);
                let grouped = self.shifted_witness(&digits, false, shifts);
                // Grouped, universal, and reversed universal have control
                // blocks at depths 1, 2 and 3 in the precommitted tree.
                if cost(&grouped) + c.movement_cost(true)
                    <= cost(&best) + c.movement_cost(false) + 32 * (1 + usize::from(rev))
                {
                    return Ok((grouped, false));
                }
            }
            return Ok((best, rev));
        }
        Ok((fw, false))
    }
    fn shifted_witness(&self, digits: &[usize], reverse: bool, shifts: Witness) -> Witness {
        let p = self.profile;
        let mut pool: Vec<_> = (0..p.n).collect();
        // Consume the very same rows in either leaf. At pool length n,
        // the two selector values then sum to n-1, including duplicates.
        let mut take = |d: usize| {
            let pos = pool.iter().position(|&i| digits[i] == d).unwrap();
            let s = if reverse { pool.len() - 1 - pos } else { pos };
            (scriptnum(s), self.node(pool.remove(pos), d))
        };

        let mut w = Vec::with_capacity(p.witness_items());
        let c = variable::code(p.method);
        let mut nodes = vec![vec![]; c.digits.len()];
        for (i, d) in variable::order(c, &shifts).unwrap() {
            let (pos, node) = take(d);
            w.push(pos);
            nodes[i] = node;
        }
        w.extend(nodes);
        w.extend(shifts);
        for d in variable::fixed(p) {
            let (pos, node) = take(d);
            w.extend([pos, node]);
        }
        w
    }
    fn witness(&self, mask: usize, digits: &[usize], reverse: bool) -> Witness {
        let p = self.profile;
        if p.method.variable() {
            return self.shifted_witness(digits, reverse, variable::selectors(p, digits).unwrap());
        }
        let mut pool: Vec<_> = (0..p.n).collect();
        if reverse {
            pool.reverse();
        }
        let order = if p.method == Method::Mixed {
            stages(mask)
        } else {
            p.groups()
                .enumerate()
                .flat_map(|(d, (_, c))| std::iter::repeat_n(d, c))
                .collect()
        };
        let mut w = vec![];
        for (j, d) in order.into_iter().enumerate() {
            let pos = pool.iter().position(|&i| digits[i] == d).unwrap();
            let row = pool.remove(pos);
            let off = usize::from(p.method == Method::Mixed && j >= 3 && (j - 3) % 2 == 1) * 2;
            w.push(scriptnum(pos + off));
            w.push(self.node(row, d));
        }
        w
    }
}
pub fn scriptnum(n: usize) -> Vec<u8> {
    if n == 0 {
        return vec![];
    }
    let len = (usize::BITS - n.leading_zeros() + 8) / 8;
    n.to_le_bytes()[..len as usize].to_vec()
}
pub(crate) fn selector(raw: &[u8]) -> Result<i64> {
    ensure!(raw.len() <= 4, "selector too wide");
    let mut v = 0i64;
    for (i, &b) in raw.iter().enumerate() {
        v |= (b as i64) << (8 * i);
    }
    if raw.last().is_some_and(|b| b & 128 != 0) {
        v = -(v ^ (128i64 << (8 * (raw.len() - 1))));
    }
    Ok(v)
}
pub struct Opening {
    pub digits: Vec<usize>,
    pub suffix: Vec<Vec<Key>>,
    pub rank: Big,
}
pub fn open(p: &Profile, ends: &[Key], w: &[Vec<u8>], reverse: bool) -> Result<Opening> {
    ensure!(
        ends.len() == p.n
            && (w.len() == p.witness_items() || (!reverse && Some(w.len()) == p.grouped_items())),
        "wrong witness shape"
    );
    ensure!(
        !reverse || p.method.mirrored(),
        "unexpected reversed roster"
    );
    let mut pool: Vec<_> = (0..p.n).collect();
    if reverse {
        pool.reverse();
    }
    let mut select = |raw: &[u8], second: bool| -> Result<usize> {
        let s = selector(raw)?;
        let i = if second { s.max(2) - 2 } else { s };
        ensure!(
            i >= 0 && (i as usize) < pool.len(),
            "selector outside roster"
        );
        Ok(pool.remove(i as usize))
    };
    let mut digits = vec![p.last(); p.n];
    let mut suffix: Vec<_> = ends.iter().map(|&e| vec![e]).collect();
    let mut check = |i: usize, k: Key, d: usize| -> Result<()> {
        digits[i] = d;
        let mut row = vec![k];
        for _ in d..p.last() {
            row.push(hash(&[row.last().unwrap()]));
        }
        ensure!(row.last() == Some(&ends[i]), "wrong chain endpoint");
        suffix[i] = row;
        Ok(())
    };
    let node = |raw: &[u8]| -> Result<Key> {
        ensure!(
            raw.len() <= MAX_SCRIPT_ELEMENT_SIZE,
            "oversized witness element"
        );
        if p.method.guard() {
            ensure!(raw.len() == 32, "wrong opening width");
        }
        if p.prefix() != 0 {
            Ok(hash(&[raw]))
        } else {
            Ok(raw.try_into()?)
        }
    };
    let mut mask = 0;
    if p.method.variable() {
        let c = variable::code(p.method);
        let len = if w.len() == p.witness_items() {
            c.shifts
        } else {
            variable::GROUPED.len()
        };
        let (indices, w) = w.split_at(c.digits.len());
        let (nodes, w) = w.split_at(c.digits.len());
        let (shifts, fixed) = w.split_at(len);
        for (raw, (i, d)) in indices.iter().zip(variable::order(c, shifts)?) {
            check(select(raw, false)?, node(&nodes[i])?, d)?;
        }
        for (pair, d) in fixed.as_chunks::<2>().0.iter().zip(variable::fixed(p)) {
            check(select(&pair[0], false)?, node(&pair[1])?, d)?;
        }
    } else if p.method == Method::Mixed {
        let mut items = w.as_chunks::<2>().0.iter();
        let mut take = |second: bool| -> Result<(usize, Key)> {
            let pair = items.next().unwrap();
            Ok((select(&pair[0], second)?, pair[1].as_slice().try_into()?))
        };
        for d in FIXED {
            let (i, k) = take(false)?;
            check(i, k, d)?;
        }
        for (j, (u, v, s)) in PAIRS.into_iter().enumerate() {
            let (i, x) = take(false)?;
            let (h, y) = take(true)?;
            let shift = if hops(y, p.last() - v - s) == ends[h] {
                mask |= 1 << j;
                s
            } else {
                0
            };
            check(i, x, u - shift)?;
            check(h, y, v + shift)?;
        }
    } else {
        let ds = p
            .groups()
            .enumerate()
            .flat_map(|(d, (_, c))| std::iter::repeat_n(d, c));
        for (pair, d) in w.as_chunks::<2>().0.iter().zip(ds) {
            check(select(&pair[0], false)?, node(&pair[1])?, d)?;
        }
    }
    let rank = p.decode(mask, &digits)?;
    Ok(Opening {
        digits,
        suffix,
        rank,
    })
}
pub fn small(v: &Big) -> Result<usize> {
    v.to_usize()
        .ok_or_else(|| anyhow::anyhow!("rank too large"))
}
