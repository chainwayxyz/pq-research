//! Variable-composition Winternitz. One opening at each internal exponent can
//! receive extra hashes. A fixed total number of extra hashes preserves the sum.
use crate::codec::{Profile, Witness, scriptnum, selector};
use anyhow::{Result, ensure};
use num_bigint::BigUint as Big;
use std::sync::LazyLock;

pub const EXTRA: usize = 98;
pub const MOBILE: usize = 98;
// Pair adjacent crossings on a path. At most ceil(MOBILE/2) crossings
// remain unmatched (see the matching argument in the encoding notes).
pub const DOUBLES: usize = (EXTRA - MOBILE.div_ceil(2)).div_ceil(2);
pub const SHIFTS: usize = EXTRA - DOUBLES;
// Maximum number of mobile openings crossing one digit boundary in the codebook.
pub const LIMIT: usize = 3;
pub const PRECISION: usize = 36;
pub const GROUPS: &[(usize, usize)] = &[
    (1, 35),
    (2, 17),
    (3, 12),
    (4, 8),
    (5, 1),
    (4, 1),
    (5, 8),
    (6, 6),
    (7, 5),
    (8, 4),
    (9, 1),
    (10, 1),
    (74, 1),
];

// The largest subset used by this profile has at most 10 + LIMIT elements.
static BINOMIAL: LazyLock<Vec<[u128; 14]>> = LazyLock::new(|| {
    let mut rows = vec![[0; 14]; 383];
    rows[0][0] = 1;
    for n in 1..rows.len() {
        rows[n][0] = 1;
        for k in 1..14 {
            rows[n][k] = rows[n - 1][k] + rows[n - 1][k - 1];
        }
    }
    rows
});

#[derive(Clone, Copy, Default)]
pub struct Branch {
    pub offset: u128,
    pub radix: u128,
}

pub struct Stage {
    // The number of chains left before this digit is pool - incoming.
    pub pool: usize,
    pub count: usize,
    pub shift: usize,
    capacity: Vec<u128>,
    branches: Vec<[Branch; LIMIT + 1]>,
}

fn state(incoming: usize, left: usize) -> usize {
    incoming * (EXTRA + 1) + left
}

impl Stage {
    pub fn capacity(&self, incoming: usize, left: usize) -> u128 {
        self.capacity[state(incoming, left)]
    }
    pub fn branch(&self, incoming: usize, left: usize, next: usize) -> Branch {
        self.branches[state(incoming, left)][next]
    }
}

// If f[d] openings move from above d to d or below, the digit count is
// b[d] + f[d] - f[d-1]. Only one new opening can join at an internal digit.
// The sum of the f[d] is the number of extra single SHA-256 applications.
// Compute suffix capacities backwards. Truncating to a whole number of
// 2^shift buckets at each stage leaves a small carry for the garbled circuit.
pub static STAGES: LazyLock<Vec<Stage>> = LazyLock::new(|| {
    let counts: Vec<_> = GROUPS
        .iter()
        .flat_map(|&(c, n)| std::iter::repeat_n(c, n))
        .collect();
    let mut stages = Vec::new();
    let mut pool = counts[MOBILE + 1];
    let states = (LIMIT + 1) * (EXTRA + 1);
    let mut child = vec![0u128; states];
    child[state(0, 0)] = 1;
    for d in (0..=MOBILE).rev() {
        let count = counts[d];
        pool += count;
        let mut capacity = vec![0u128; states];
        let mut branches = vec![[Branch::default(); LIMIT + 1]; states];
        for incoming in 0..=LIMIT {
            for left in 0..=EXTRA {
                if d == 0 && (incoming, left) != (0, EXTRA) {
                    continue;
                }
                let s = state(incoming, left);
                for next in 0..=LIMIT.min(left) {
                    let ways = child[state(next, left - next)];
                    if ways == 0 || incoming > next + usize::from(d > 0) {
                        continue;
                    }
                    let radix = BINOMIAL[pool - incoming][count + next - incoming];
                    branches[s][next] = Branch {
                        offset: capacity[s],
                        radix,
                    };
                    capacity[s] += ways * radix;
                }
            }
        }
        let width = 128 - capacity.iter().max().unwrap().leading_zeros() as usize;
        let shift = if d == 0 {
            0
        } else {
            width.saturating_sub(PRECISION)
        };
        for n in &mut capacity {
            *n >>= shift;
        }
        child.clone_from(&capacity);
        stages.push(Stage {
            pool,
            count,
            shift,
            capacity,
            branches,
        });
    }
    stages.reverse();
    stages
});

pub fn bits() -> usize {
    STAGES[0].capacity(0, EXTRA).ilog2() as usize + STAGES.iter().map(|s| s.shift).sum::<usize>()
}

pub fn encode(mut rank: Big, p: &Profile) -> Result<Vec<usize>> {
    let mut pool: Vec<_> = (0..p.n).collect();
    let mut digits = vec![p.last(); p.n];
    let (mut incoming, mut left) = (0, EXTRA);
    let mut remaining = STAGES.iter().map(|s| s.shift).sum::<usize>();
    let mut carry = u128::try_from(&rank >> remaining)?;
    rank -= Big::from(carry) << remaining;
    for (d, s) in STAGES.iter().enumerate() {
        ensure!(
            carry < s.capacity(incoming, left),
            "rank outside variable code"
        );
        remaining -= s.shift;
        let high = u128::try_from(&rank >> remaining)?;
        rank -= Big::from(high) << remaining;
        let value = (carry << s.shift) | high;
        let next = (0..=LIMIT)
            .rev()
            .find(|&f| {
                let b = s.branch(incoming, left, f);
                b.radix != 0 && b.offset <= value
            })
            .expect("a nonempty state has a branch at offset zero");
        let b = s.branch(incoming, left, next);
        carry = (value - b.offset) / b.radix;
        let mut index = (value - b.offset) % b.radix;
        let mut end = pool.len();
        for k in (1..=s.count + next - incoming).rev() {
            end -= 1;
            while BINOMIAL[end][k] > index {
                end -= 1;
            }
            index -= BINOMIAL[end][k];
            digits[pool.remove(end)] = d;
        }
        incoming = next;
        left -= next;
    }
    debug_assert_eq!((incoming, left, carry), (0, 0, 0));
    Ok(digits)
}

fn crossings(p: &Profile, digits: &[usize]) -> Result<Vec<usize>> {
    let mut counts = vec![0; p.last() + 1];
    ensure!(digits.len() == p.n, "wrong chain count");
    for &d in digits {
        ensure!(d <= p.last(), "digit out of range");
        counts[d] += 1;
    }
    let mut f = vec![0];
    let mut total = 0;
    for (d, s) in STAGES.iter().enumerate() {
        ensure!(counts[d] + f[d] >= s.count, "negative crossing count");
        let next = counts[d] + f[d] - s.count;
        ensure!(
            next <= LIMIT && f[d] <= next + usize::from(d > 0),
            "invalid crossing count"
        );
        f.push(next);
        total += next;
    }
    ensure!(total == EXTRA && f[p.last()] == 0, "incorrect hash sum");
    Ok(f)
}

pub fn decode(p: &Profile, digits: &[usize]) -> Result<Big> {
    let f = crossings(p, digits)?;
    let mut rank = Big::default();
    let mut written = 0;
    let (mut carry, mut left) = (0, 0);
    for (d, s) in STAGES.iter().enumerate().rev() {
        let (incoming, next) = (f[d], f[d + 1]);
        left += next;
        let b = s.branch(incoming, left, next);
        ensure!(b.radix != 0, "unused variable branch");
        let (mut pos, mut k, mut index) = (0, 0, 0);
        for &v in digits {
            if v == d {
                k += 1;
                index += BINOMIAL[pos][k];
            }
            pos += usize::from(v >= d);
        }
        let value = b.offset + b.radix * carry + index;
        carry = value >> s.shift;
        ensure!(carry < s.capacity(incoming, left), "unused variable bucket");
        rank |= Big::from(value & ((1u128 << s.shift) - 1)) << written;
        written += s.shift;
    }
    Ok(rank | (Big::from(carry) << written))
}

// Match an odd-length path first when crossing the next boundary. A new
// path can start only at the current digit, whose one mobile node is free.
pub fn selectors(p: &Profile, digits: &[usize]) -> Result<Witness> {
    let f = crossings(p, digits)?;
    let mut active: Vec<usize> = vec![];
    let mut lengths = [0usize; MOBILE];
    for d in (1..=MOBILE).rev() {
        active.sort_by_key(|&i| lengths[i].is_multiple_of(2));
        if f[d] > active.len() {
            active.push(d - 1);
        }
        active.truncate(f[d]);
        for &i in &active {
            lengths[i] += 1;
        }
    }
    let mut pool: Vec<_> = (0..MOBILE).collect();
    let mut out = Vec::with_capacity(SHIFTS);
    for (step, stop) in [(2, DOUBLES), (1, SHIFTS)] {
        for (i, n) in lengths.iter_mut().enumerate().rev() {
            let count = (*n / step).min(stop - out.len());
            if count > 0 {
                let pos = pool.iter().position(|&j| j == i).unwrap();
                out.push(scriptnum(MOBILE - 1 - pos));
                out.extend(std::iter::repeat_n(vec![], count - 1));
                pool.remove(pos);
                pool.push(i);
                *n -= count * step;
            }
        }
        ensure!(out.len() == stop, "insufficient paired shifts");
    }
    Ok(out)
}

/// (Original mobile witness index, actual digit), in endpoint consumption order.
pub fn order(shifts: &[Vec<u8>]) -> Result<Vec<(usize, usize)>> {
    let mut pool: Vec<_> = (0..MOBILE).map(|j| (j, j + 1)).collect();
    for (j, raw) in shifts.iter().enumerate() {
        let i = usize::try_from(selector(raw)?)?;
        ensure!(i < MOBILE, "shift selector outside mobile pool");
        let (index, d) = pool.remove(MOBILE - 1 - i);
        let step = 1 + usize::from(j < DOUBLES);
        ensure!(d >= step, "shift past start of chain");
        pool.push((index, d - step));
    }
    Ok(pool)
}

pub fn fixed(p: &Profile) -> impl Iterator<Item = usize> + '_ {
    p.counts[..p.last()]
        .iter()
        .enumerate()
        .flat_map(|(d, &c)| std::iter::repeat_n(d, c - usize::from(d > 0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::choose;
    use std::collections::BTreeMap;

    #[test]
    fn rank_table_branches_fit_the_integer_and_circuit_widths() {
        // Check every table entry with arbitrary precision, independently
        // of the fixed-width binomial lookup used by the actual codec.
        assert_eq!(STAGES.iter().map(|s| s.shift).sum::<usize>(), 2079);
        assert_eq!(STAGES[0].capacity(0, EXTRA), 36_778_854_751_933);
        for (d, stage) in STAGES.iter().enumerate() {
            let local = choose(stage.pool, stage.count + LIMIT).bits() as usize;
            for a in 0..=LIMIT {
                for q in 0..=EXTRA {
                    let mut end = Big::default();
                    for b in 0..=LIMIT {
                        let branch = stage.branch(a, q, b);
                        if branch.radix == 0 {
                            continue;
                        }
                        assert!(q >= b && a <= b + usize::from(d > 0));
                        let radix = choose(stage.pool - a, stage.count + b - a);
                        assert!(radix.bits() <= local as u64);
                        assert_eq!(Big::from(branch.radix), radix);
                        assert_eq!(Big::from(branch.offset), end);
                        let child = if d == MOBILE {
                            assert_eq!((b, q), (0, 0));
                            1
                        } else {
                            STAGES[d + 1].capacity(b, q - b)
                        };
                        assert!(child > 0);
                        end += radix * child;
                    }
                    assert!(end.bits() <= (local + PRECISION + 1).min(128) as u64);
                    let capacity = end >> stage.shift;
                    assert!(d == 0 || capacity.bits() <= PRECISION as u64);
                    assert_eq!(Big::from(stage.capacity(a, q)), capacity);
                }
            }
        }
    }

    #[test]
    fn every_crossing_sequence_can_use_the_scripted_double_hashes() {
        // Retain the worst pairing count at every reachable
        // (active paths, odd length paths, hashes already assigned) state.
        let mut states = BTreeMap::from([((0usize, 0usize, 0usize), 0usize)]);
        for _ in 0..MOBILE {
            let mut next = BTreeMap::new();
            for ((active, odd, used), pairs) in states {
                for count in 0..=(active + 1).min(LIMIT).min(EXTRA - used) {
                    let matched = count.min(odd);
                    let key = (count, count - matched, used + count);
                    let best = next.entry(key).or_insert(usize::MAX);
                    *best = (*best).min(pairs + matched);
                }
            }
            states = next;
        }
        let minimum = states
            .into_iter()
            .filter(|&((_, _, used), _)| used == EXTRA)
            .map(|(_, pairs)| pairs)
            .min();
        assert_eq!(minimum, Some(DOUBLES));
    }
}
