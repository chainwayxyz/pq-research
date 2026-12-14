//! Constant-work placements with variable digit multiplicities.
//! The funded profile sets the nominal histogram, movable paths and rank table.
use crate::codec::{Method, Profile, Witness, scriptnum, selector};
use anyhow::{Result, ensure};
use num_bigint::BigUint as Big;
use std::sync::LazyLock;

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

// Increasing digit order. The compact roster uses all 100 nonterminal
// distances, including 1. There are 74 further, unopened endpoints.
const NOMINAL: [usize; 100] = [
    0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2,
    2, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 3, 3,
    3, 4, 4, 3, 5, 4, 4, 4, 4, 5, 4, 4, 5, 4, 6, 5, 5, 5, 6, 6, 5, 6, 7, 6, 6, 7, 7, 6, 7, 7, 8, 7,
    8, 7, 10, 10,
];
const MOVABLE: [usize; 100] = [
    0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1,
    1, 2, 2, 1, 2, 1, 1, 1, 1, 2, 1, 1, 2, 1, 2, 2, 1, 1, 2, 2, 1, 2, 2, 2, 1, 2, 2, 1, 1, 2, 2, 1,
    2, 1, 3, 3,
];

// The largest subset has at most ten nominal plus five incoming paths.
static BINOMIAL: LazyLock<Vec<[u128; 16]>> = LazyLock::new(|| {
    let mut rows = vec![[0; 16]; 383];
    rows[0][0] = 1;
    for n in 1..rows.len() {
        rows[n][0] = 1;
        for k in 1..16 {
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
    // Before processing this digit, pool - incoming chains are still free.
    pub pool: usize,
    pub count: usize,
    pub mobile: usize,
    pub shift: usize,
    pub start: usize,
    pub span: usize,
    pub limit: usize,
    capacity: Vec<u128>,
    branches: Vec<Branch>,
}

impl Stage {
    pub fn capacity(&self, incoming: usize, left: usize) -> u128 {
        if !(self.start..self.start + self.span).contains(&left) || incoming > self.limit {
            return 0;
        }
        self.capacity[incoming * self.span + left - self.start]
    }
    pub fn branch(&self, incoming: usize, left: usize, next: usize) -> Branch {
        if !(self.start..self.start + self.span).contains(&left)
            || incoming > self.limit
            || next > self.limit
        {
            return Branch::default();
        }
        self.branches[(incoming * self.span + left - self.start) * (self.limit + 1) + next]
    }
}

pub struct Code {
    pub stages: Vec<Stage>,
    pub digits: Vec<usize>,
    pub counts: Vec<usize>,
    pub extra: usize,
    pub limit: usize,
    pub precision: usize,
    pub doubles: usize,
    pub shifts: usize,
}

static ORIGINAL: LazyLock<Code> = LazyLock::new(|| {
    let counts = GROUPS
        .iter()
        .flat_map(|&(n, k)| std::iter::repeat_n(n, k))
        .collect();
    let mut mobile = vec![1; 99];
    mobile[0] = 0;
    Code::new(counts, &mobile, 98, 3, 36, 99)
});

static COMPACT: LazyLock<Code> = LazyLock::new(|| {
    let mut counts = NOMINAL.to_vec();
    counts.push(74);
    Code::new(counts, &MOVABLE, 144, 5, 40, 32)
});

pub fn code(m: Method) -> &'static Code {
    match m {
        Method::Variable | Method::Strict => &ORIGINAL,
        Method::Compact | Method::CompactStrict => &COMPACT,
        _ => unreachable!("expected a variable composition"),
    }
}

impl Code {
    fn new(
        counts: Vec<usize>,
        mobile: &[usize],
        extra: usize,
        limit: usize,
        precision: usize,
        span: usize,
    ) -> Self {
        let last = counts.len() - 1;
        assert_eq!(last, mobile.len());
        assert_eq!(mobile[0], 0);
        let mut digits = vec![];
        // Maximum independent-set weight on the line of boundaries. An
        // unmatched crossing contributes at most this much in total.
        let (mut prev, mut best) = (0, 0);
        for (d, &n) in mobile.iter().enumerate() {
            assert!(n <= counts[d]);
            digits.extend(std::iter::repeat_n(d, n));
            (prev, best) = (best, best.max(prev + n));
        }
        let doubles = extra.saturating_sub(best).div_ceil(2);
        let mut stages: Vec<Stage> = Vec::new();
        let mut pool = counts[last];
        for d in (0..last).rev() {
            let count = counts[d];
            pool += count;
            let distance = last - d;
            // A 32-value window follows the typical cumulative sum of the
            // compact code. The original profile retains every suffix sum.
            let start = if span == extra + 1 {
                0
            } else {
                (distance * (18500 - 36 * distance) / 10000)
                    .saturating_sub(17)
                    .min(extra + 1 - span)
            };
            let states = (limit + 1) * span;
            let mut capacity = vec![0u128; states];
            let mut branches = vec![Branch::default(); states * (limit + 1)];
            for incoming in 0..=limit {
                for left in start..start + span {
                    if d == 0 && (incoming, left) != (0, extra) {
                        continue;
                    }
                    let index = incoming * span + left - start;
                    for next in 0..=limit.min(left) {
                        if incoming > next + mobile[d] {
                            continue;
                        }
                        let ways = match stages.last() {
                            Some(child) => child.capacity(next, left - next),
                            None => u128::from((next, left) == (0, 0)),
                        };
                        if ways == 0 {
                            continue;
                        }
                        let radix = BINOMIAL[pool - incoming][count + next - incoming];
                        branches[index * (limit + 1) + next] = Branch {
                            offset: capacity[index],
                            radix,
                        };
                        capacity[index] += ways * radix;
                    }
                }
            }
            let width = 128 - capacity.iter().max().unwrap().leading_zeros() as usize;
            let shift = if d == 0 {
                0
            } else {
                width.saturating_sub(precision)
            };
            for n in &mut capacity {
                *n >>= shift;
            }
            stages.push(Stage {
                pool,
                count,
                mobile: mobile[d],
                shift,
                start,
                span,
                limit,
                capacity,
                branches,
            });
        }
        stages.reverse();
        Self {
            stages,
            digits,
            counts,
            extra,
            limit,
            precision,
            doubles,
            shifts: extra - doubles,
        }
    }

    pub fn bits(&self) -> usize {
        self.stages[0].capacity(0, self.extra).ilog2() as usize
            + self.stages.iter().map(|s| s.shift).sum::<usize>()
    }
}
pub fn encode(mut rank: Big, p: &Profile) -> Result<Vec<usize>> {
    let c = code(p.method);
    let mut pool: Vec<_> = (0..p.n).collect();
    let mut digits = vec![p.last(); p.n];
    let (mut incoming, mut left) = (0, c.extra);
    let mut remaining = c.stages.iter().map(|s| s.shift).sum::<usize>();
    let mut carry = u128::try_from(&rank >> remaining)?;
    rank -= Big::from(carry) << remaining;
    for (d, s) in c.stages.iter().enumerate() {
        ensure!(
            carry < s.capacity(incoming, left),
            "rank outside variable code"
        );
        remaining -= s.shift;
        let high = u128::try_from(&rank >> remaining)?;
        rank -= Big::from(high) << remaining;
        let value = (carry << s.shift) | high;
        let next = (0..=c.limit)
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
    let c = code(p.method);
    let mut counts = vec![0; p.last() + 1];
    ensure!(digits.len() == p.n, "wrong chain count");
    for &d in digits {
        ensure!(d <= p.last(), "digit out of range");
        counts[d] += 1;
    }
    let mut f = vec![0];
    let mut total = 0;
    for (d, s) in c.stages.iter().enumerate() {
        ensure!(counts[d] + f[d] >= s.count, "negative crossing count");
        let next = counts[d] + f[d] - s.count;
        ensure!(
            next <= c.limit && f[d] <= next + s.mobile,
            "invalid crossing count"
        );
        f.push(next);
        total += next;
    }
    ensure!(total == c.extra && f[p.last()] == 0, "incorrect hash sum");
    Ok(f)
}

pub fn decode(p: &Profile, digits: &[usize]) -> Result<Big> {
    let c = code(p.method);
    let f = crossings(p, digits)?;
    let mut rank = Big::default();
    let mut written = 0;
    let (mut carry, mut left) = (0, 0);
    for (d, s) in c.stages.iter().enumerate().rev() {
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

// Continue odd paths first to pair adjacent steps. Only a rise in f
// starts a new path and each such start has a reserved mobile opening.
pub fn selectors(p: &Profile, digits: &[usize]) -> Result<Witness> {
    let c = code(p.method);
    let f = crossings(p, digits)?;
    let mobile = c.digits.len();
    let mut active: Vec<usize> = vec![];
    let mut lengths = vec![0usize; mobile];
    let mut base = mobile;
    for d in (1..p.last()).rev() {
        base -= c.stages[d].mobile;
        active.sort_by_key(|&i| lengths[i].is_multiple_of(2));
        let new = f[d].saturating_sub(active.len());
        active.extend(base..base + new);
        active.truncate(f[d]);
        for &i in &active {
            lengths[i] += 1;
        }
    }
    let mut pool: Vec<_> = (0..mobile).collect();
    let mut out = Vec::with_capacity(c.shifts);
    for (step, stop) in [(2, c.doubles), (1, c.shifts)] {
        for (i, n) in lengths.iter_mut().enumerate().rev() {
            let count = (*n / step).min(stop - out.len());
            if count > 0 {
                let pos = pool.iter().position(|&j| j == i).unwrap();
                out.push(scriptnum(mobile - 1 - pos));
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

// Optional leaf for common histograms. Each selector moves one digest
// to the top and applies a PUBLIC, fixed number of hashes. The sum of
// lengths must be identical on every leaf of the same funded roster.
pub static GROUPED: LazyLock<Vec<usize>> = LazyLock::new(|| {
    let steps: Vec<_> = [17, 9, 7, 5, 4, 3, 2, 2]
        .into_iter()
        .enumerate()
        .rev()
        .flat_map(|(i, n)| std::iter::repeat_n(i + 1, n))
        .collect();
    assert_eq!(steps.iter().sum::<usize>(), COMPACT.extra);
    assert!(steps.len() < COMPACT.shifts);
    steps
});

impl Code {
    pub fn step(&self, grouped: bool, index: usize) -> usize {
        if grouped {
            GROUPED[index]
        } else {
            1 + usize::from(index < self.doubles)
        }
    }
    // Include the witness length byte, TOALT, FROMALT and ROLL, plus
    // the shortest SHA-256 opcode sequence for each transfer.
    pub fn movement_cost(&self, grouped: bool) -> usize {
        let n = if grouped { GROUPED.len() } else { self.shifts };
        (0..n).map(|i| 4 + self.step(grouped, i).div_ceil(2)).sum()
    }
}

// Cover the crossing counts f[1..last] by intervals of the prescribed
// lengths. Prefer cuts at rises and falls to avoid fragmenting the rest.
// A greedy miss is harmless: the universal schedule remains available.
fn cover(f: &[usize], prefer_edges: bool, reverse: bool) -> Option<Vec<Vec<usize>>> {
    let mut h = f.to_vec();
    let mut cuts = vec![vec![]; f.len()];
    for &step in GROUPED.iter() {
        let mut run = 0;
        let mut best = None;
        for i in 1..h.len() - 1 {
            run = if h[i] > 0 { run + 1 } else { 0 };
            if run < step {
                continue;
            }
            let j = i + 1 - step;
            let slope = usize::from(h[j] > h[j - 1]) + usize::from(h[i] > h[i + 1]);
            let edges = usize::from(h[j - 1] == 0) + usize::from(h[i + 1] == 0);
            let score = (
                slope,
                if prefer_edges { edges } else { 0 },
                if reverse { i } else { h.len() - i },
            );
            best = best.max(Some((score, i)));
        }
        let (_, end) = best?;
        for v in &mut h[end + 1 - step..=end] {
            *v -= 1;
        }
        cuts[end].push(step);
    }
    debug_assert!(h.iter().all(|&x| x == 0));
    Some(cuts)
}

pub fn grouped_selectors(p: &Profile, digits: &[usize]) -> Result<Option<Witness>> {
    let c = code(p.method);
    let f = crossings(p, digits)?;
    let Some(cuts) = [(true, false), (true, true), (false, false), (false, true)]
        .into_iter()
        .find_map(|(edges, rev)| cover(&f, edges, rev))
    else {
        return Ok(None);
    };
    // Join adjacent intervals. After subtracting intervals spanning both
    // boundaries, starts minus ends is still f[d]-f[d+1] <= mobile[d].
    let mut available = vec![vec![]; f.len()];
    let mut base = c.digits.len();
    let mut moves = vec![];
    for d in (1..p.last()).rev() {
        let end = base;
        base -= c.stages[d].mobile;
        let mut supply = std::mem::take(&mut available[d]);
        supply.extend(base..end);
        ensure!(supply.len() >= cuts[d].len(), "insufficient mobile paths");
        for (&step, index) in cuts[d].iter().zip(supply) {
            moves.push((step, index));
            available[d - step].push(index);
        }
    }
    // Hashing one digest in several intervals commutes with hashing any
    // other digest. The roll indices account for the resulting permutation.
    moves.sort_unstable_by(|a, b| b.cmp(a));
    let mut pool: Vec<_> = (0..c.digits.len()).collect();
    let mut out = Vec::with_capacity(moves.len());
    for (step, index) in moves {
        debug_assert_eq!(step, GROUPED[out.len()]);
        let i = pool.iter().position(|&k| k == index).unwrap();
        out.push(scriptnum(pool.len() - 1 - i));
        pool.remove(i);
        pool.push(index);
    }
    Ok(Some(out))
}

/// (Original mobile witness index, actual digit), in endpoint consumption order.
pub fn order(c: &Code, shifts: &[Vec<u8>]) -> Result<Vec<(usize, usize)>> {
    let mut pool: Vec<_> = c.digits.iter().copied().enumerate().collect();
    for (j, raw) in shifts.iter().enumerate() {
        let i = usize::try_from(selector(raw)?)?;
        ensure!(i < pool.len(), "shift selector outside mobile pool");
        let (index, d) = pool.remove(pool.len() - 1 - i);
        let step = c.step(shifts.len() != c.shifts, j);
        ensure!(d >= step, "shift past start of chain");
        pool.push((index, d - step));
    }
    Ok(pool)
}

pub fn fixed(p: &Profile) -> impl Iterator<Item = usize> {
    code(p.method)
        .stages
        .iter()
        .enumerate()
        .flat_map(|(d, s)| std::iter::repeat_n(d, s.count - s.mobile))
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
        for (m, bits, low, head) in [
            (Method::Variable, 2124, 2079, 36_778_854_751_933u128),
            (Method::Compact, 2144, 2104, 1_180_611_172_631),
        ] {
            let c = code(m);
            assert_eq!(c.bits(), bits);
            assert_eq!(c.stages.iter().map(|s| s.shift).sum::<usize>(), low);
            assert_eq!(c.stages[0].capacity(0, c.extra), head);
            for (d, stage) in c.stages.iter().enumerate() {
                let local = choose(stage.pool, stage.count + c.limit).bits() as usize;
                for a in 0..=c.limit {
                    for q in 0..=c.extra {
                        let mut end = Big::default();
                        for b in 0..=c.limit {
                            let branch = stage.branch(a, q, b);
                            if branch.radix == 0 {
                                continue;
                            }
                            assert!(q >= b && a <= b + stage.mobile);
                            let radix = choose(stage.pool - a, stage.count + b - a);
                            assert!(radix.bits() <= local as u64);
                            assert_eq!(Big::from(branch.radix), radix);
                            assert_eq!(Big::from(branch.offset), end);
                            let child = if d + 1 == c.stages.len() {
                                assert_eq!((b, q), (0, 0));
                                1
                            } else {
                                c.stages[d + 1].capacity(b, q - b)
                            };
                            assert!(child > 0);
                            end += radix * child;
                        }
                        assert!(end.bits() <= (local + c.precision + 1).min(128) as u64);
                        let capacity = end >> stage.shift;
                        assert!(d == 0 || capacity.bits() <= c.precision as u64);
                        assert_eq!(Big::from(stage.capacity(a, q)), capacity);
                    }
                }
            }
        }
    }
    #[test]
    fn every_crossing_sequence_can_use_the_scripted_double_hashes() {
        // Retain the worst pairing count at every reachable
        // (active paths, odd length paths, hashes already assigned) state.
        for m in [Method::Variable, Method::Compact] {
            let c = code(m);
            let mut states = BTreeMap::from([((0usize, 0usize, 0usize), 0usize)]);
            for stage in c.stages.iter().skip(1).rev() {
                let mut next = BTreeMap::new();
                for ((active, odd, used), pairs) in states {
                    for count in 0..=(active + stage.mobile).min(c.limit).min(c.extra - used) {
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
                .filter(|&((_, _, used), _)| used == c.extra)
                .map(|(_, pairs)| pairs)
                .min();
            assert_eq!(minimum, Some(c.doubles));
        }
    }
}
