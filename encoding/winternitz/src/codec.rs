//! Constant-composition, mixed-stage and small lexicographic Winternitz placements.
use crate::{Key, hash, random_key};
use anyhow::{Result, bail, ensure};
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
}
impl std::str::FromStr for Method {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let m = if s == "mixed" {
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
    pub fn width(&self) -> usize {
        self.last().ilog2() as usize + 1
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
                for _ in 0..profile.last() {
                    row.push(hash(&[row.last().unwrap()]));
                }
                row
            })
            .collect();
        let ends = chains.iter().map(|r| r[profile.last()]).collect();
        Self {
            profile,
            chains,
            ends,
        }
    }
    /// Consuming the signer prevents reuse of this one-time key through the API.
    pub fn sign(self, value: Big, width: usize, mirror: bool) -> Result<(Witness, bool)> {
        ensure!(
            width > 0 && width <= self.profile.bits && value.bits() <= width as u64,
            "symbol does not fit"
        );
        let (mask, digits) = self.profile.encode(value)?;
        let fw = self.witness(mask, &digits, false);
        if mirror && self.profile.method == Method::Radix(101) {
            let rw = self.witness(mask, &digits, true);
            let cost = |w: &Witness| w.iter().step_by(2).map(Vec::len).sum::<usize>();
            if cost(&rw) + 32 < cost(&fw) {
                return Ok((rw, true));
            }
        }
        Ok((fw, false))
    }
    pub(crate) fn witness(&self, mask: usize, digits: &[usize], reverse: bool) -> Witness {
        let p = &self.profile;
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
            w.push(self.chains[row][d].to_vec());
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
fn selector(raw: &[u8]) -> Result<i64> {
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
        ends.len() == p.n && w.len() == 2 * (p.n - p.counts[p.last()]),
        "wrong witness shape"
    );
    ensure!(
        !reverse || p.method == Method::Radix(101),
        "unexpected reversed roster"
    );
    let mut pool: Vec<_> = (0..p.n).collect();
    if reverse {
        pool.reverse();
    }
    let mut items = w.as_chunks::<2>().0.iter();
    let mut take = |second: bool| -> Result<(usize, Key)> {
        let pair = items.next().unwrap();
        let s = selector(&pair[0])?;
        let i = if second { s.max(2) - 2 } else { s };
        ensure!(
            i >= 0 && (i as usize) < pool.len(),
            "selector outside roster"
        );
        Ok((pool.remove(i as usize), pair[1].as_slice().try_into()?))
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
    let mut mask = 0;
    if p.method == Method::Mixed {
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
        for (d, (_, c)) in p.groups().enumerate() {
            for _ in 0..c {
                let (i, k) = take(false)?;
                check(i, k, d)?;
            }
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
