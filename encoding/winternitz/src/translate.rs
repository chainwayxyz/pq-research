//! Fixed-cardinality threshold translation from authenticated chain suffixes to digit-bit labels.
use crate::{
    Key, Pair,
    circuit::merge_gates,
    codec::{FIXED, Keys, Method, Opening, PAIRS, Profile},
    hash, variable, xor,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha512};
type Available = Vec<Vec<Option<Key>>>;
pub type Pins = Vec<Vec<Pair>>;
fn pin(key: Key) -> Pair {
    let d = Sha512::digest(key);
    [d[..32].try_into().unwrap(), d[32..].try_into().unwrap()]
}
// The sum of reachable thresholds in each group is invariant under all 15 mixed-stage toggles.
const GROUPS: &[&[usize]] = &[
    &[44],
    &[43],
    &[14],
    &[13],
    &[0],
    &[10, 24, 33],
    &[12, 27, 39],
    &[4, 6, 8, 11, 17, 18, 23, 26, 30, 31, 36, 38, 42],
    &[
        1, 2, 3, 5, 7, 9, 15, 16, 19, 20, 21, 22, 25, 28, 29, 32, 34, 35, 37, 40, 41,
    ],
];
fn idx(i: usize) -> [u8; 4] {
    (i as u32).to_be_bytes()
}
fn node(ctx: &Key, i: usize, d: usize, k: &Key) -> Key {
    let tag = if i < 256 {
        hash(&[b"Clementine/node-pad/v1", ctx, &[i as u8, d as u8]])
    } else {
        hash(&[
            b"Clementine/node-pad/wide/v1",
            ctx,
            &(i as u16).to_be_bytes(),
            &[d as u8],
        ])
    };
    hash(&[&tag, &tag, k])
}
/// Sort a column containing between lo and hi active keys. Keeping the
/// prefix through hi (or suffix from lo) suffices because comparators
/// preserve the total number of active keys.
fn selection(n: usize, lo: usize, hi: usize, run: usize, offset: usize) -> Vec<(usize, usize)> {
    fn sort(
        start: usize,
        size: usize,
        n: usize,
        run: usize,
        offset: usize,
        g: &mut Vec<(usize, usize)>,
    ) {
        if start >= n || (start + offset) / run == ((start + size).min(n) - 1 + offset) / run {
            return;
        }
        let half = size / 2;
        sort(start, half, n, run, offset, g);
        sort(start + half, half, n, run, offset, g);
        g.extend(
            merge_gates((n - start).min(size), size)
                .into_iter()
                .map(|(i, j)| (start + i, start + j)),
        );
    }
    let mut gates = vec![];
    sort(0, n.next_power_of_two(), n, run, offset, &mut gates);
    let mut needed = vec![false; n];
    let range = if hi <= n - lo { 0..hi } else { lo..n };
    needed[range].fill(true);
    let mut keep = vec![];
    for (i, j) in gates.into_iter().rev() {
        if needed[i] || needed[j] {
            needed[i] = true;
            needed[j] = true;
            keep.push((i, j));
        }
    }
    keep.reverse();
    keep
}

#[derive(Clone, Copy)]
enum Complement {
    Secret,
    Public,
    From(usize),
}

struct Network {
    count: usize,
    gates: Vec<(usize, usize)>,
    // If the high (OR) wire ends here and is known present, it has no
    // complement. The two input complements need just the low complement
    // and the opposite input. Neither direction needs a ciphertext.
    terminal: Vec<bool>,
    ends: Vec<Complement>,
}

fn groups(p: &Profile) -> Vec<Vec<usize>> {
    match p.method {
        Method::Mixed => GROUPS.iter().map(|x| x.to_vec()).collect(),
        m if m.variable() => vec![(0..p.last()).collect()],
        _ => (0..p.last()).map(|i| vec![i]).collect(),
    }
}

type Gates = Vec<(usize, usize)>;

// 60 comparators instead of 63 for a complete 16-wire Batcher sort.
// https://bertdobbelaere.github.io/sorting_networks.html#N16L60D10
// The zero-one test below checks the whole network and the 15-wire case.
#[rustfmt::skip]
const SORT16: [(usize,usize);60] = [
    (0,13),(1,12),(2,15),(3,14),(4,8),(5,6),(7,11),(9,10),
    (0,5),(1,7),(2,9),(3,4),(6,13),(8,14),(10,15),(11,12),
    (0,1),(2,3),(4,5),(6,8),(7,9),(10,11),(12,13),(14,15),
    (0,2),(1,3),(4,10),(5,11),(6,7),(8,9),(12,14),(13,15),
    (1,2),(3,12),(4,6),(5,7),(8,10),(9,11),(13,14),
    (1,4),(2,6),(5,8),(7,10),(9,13),(11,14),
    (2,4),(3,6),(9,12),(11,13),
    (3,5),(6,8),(7,9),(10,12),
    (3,4),(5,6),(7,8),(9,10),(11,12),
    (6,7),(8,9),
];

// Sort a binary column with at most k present keys. Return only the wires
// that may be active. All discarded wires are known to be empty.
fn bounded_sort(start: usize, n: usize, k: usize, compact: bool, gates: &mut Gates) -> Vec<usize> {
    fn merge(
        mut a: Vec<usize>,
        mut b: Vec<usize>,
        k: usize,
        compact: bool,
        gates: &mut Gates,
    ) -> Vec<usize> {
        a.truncate(k);
        b.truncate(k);
        if a.is_empty() {
            return b;
        }
        if b.is_empty() {
            return a;
        }
        if a.len() == 1 && b.len() == 1 {
            gates.push((a[0], b[0]));
            a.extend(b);
            a.truncate(k);
            return a;
        }
        // A run of t ones contributes ceil(t/2) to the even subproblem
        // and floor(t/2) to the odd one. The two even counts combined
        // exceed the odd counts by at most two.
        let stride = |v: &[usize], offset| v.iter().skip(offset).step_by(2).copied().collect();
        // At a proper even cutoff, cross the even and odd subsequences.
        // Their populations differ by at most one, so neither needs more
        // than k/2 wires. Compare aligned positions to put the odd one first.
        if compact && k.is_multiple_of(2) && k < a.len() + b.len() {
            let x = merge(stride(&a, 0), stride(&b, 1), k / 2, compact, gates);
            let y = merge(stride(&a, 1), stride(&b, 0), k / 2, compact, gates);
            let mut out = Vec::with_capacity(k);
            for (&i, &j) in x.iter().zip(&y) {
                gates.push((i, j));
                out.extend([i, j]);
            }
            debug_assert_eq!(out.len(), k);
            return out;
        }
        let even = merge(stride(&a, 0), stride(&b, 0), k / 2 + 1, compact, gates);
        let odd = merge(stride(&a, 1), stride(&b, 1), k / 2, compact, gates);
        let mut out = Vec::with_capacity(even.len() + odd.len());
        for (i, &wire) in even.iter().enumerate() {
            out.push(wire);
            if let Some(&other) = odd.get(i) {
                out.push(other);
                if let Some(&next) = even.get(i + 1) {
                    gates.push((other, next));
                }
            }
        }
        out.truncate(k);
        out
    }
    if n <= 1 || k == 0 {
        return (start..start + n.min(k)).collect();
    }
    if compact && matches!(n, 15 | 16) && k >= 12 {
        // Missing high indices are zero and can never swap with a real wire.
        gates.extend(
            SORT16
                .iter()
                .filter(|&&(_, j)| j < n)
                .map(|&(i, j)| (start + i, start + j)),
        );
        return (start..start + n.min(k)).collect();
    }
    // Each half of a 382-chain column has 191 inputs. Splitting those
    // into runs of 63 and 128 reduces padding at every deeper merge.
    let half = if compact && n == 191 { 63 } else { n / 2 };
    let a = bounded_sort(start, half, k, compact, gates);
    let b = bounded_sort(start + half, n - half, k, compact, gates);
    merge(a, b, k.min(n), compact, gates)
}

// For a total between lo and hi, pair sorted halves in opposite order
// over the first k = hi positions. All ANDs are zero. The ORs have one
// contiguous gap of at most hi - lo zeros. Move them to the last positions,
// one per residue class modulo the gap bound. Dualize for mostly full columns.
fn column(n: usize, lo: usize, hi: usize, compact: bool) -> (Gates, Vec<usize>) {
    let k = hi.min(n - lo);
    let gap = hi - lo;
    let half = n / 2;
    if k > half {
        return (selection(n, lo, hi, 1, 0), (0..n).collect());
    }
    let mut gates = vec![];
    let mut order = bounded_sort(0, half, k, compact, &mut gates);
    let second = bounded_sort(half, n - half, k, compact, &mut gates);
    gates.extend(order.iter().copied().zip(second.into_iter().rev()));
    if gap != 0 {
        for i in 0..k - gap {
            gates.push((order[i], order[i + gap]));
        }
        for i in k - gap + 1..k {
            for j in (k - gap..i).rev() {
                gates.push((order[j], order[j + 1]));
            }
        }
    }
    let mut rest = vec![true; n];
    for &wire in &order {
        rest[wire] = false;
    }
    order.extend((0..n).filter(|&i| rest[i]));
    if k < hi {
        for (a, b) in &mut gates {
            std::mem::swap(a, b);
        }
        order.reverse();
    }
    (gates, order)
}

fn network(p: &Profile, group: &[usize]) -> Network {
    let run = group.len();
    let n = p.n * run;
    let total = group
        .iter()
        .map(|&d| p.counts[..=d].iter().sum::<usize>())
        .sum::<usize>()
        + if p.method.variable() {
            variable::code(p.method).extra
        } else {
            0
        };
    let mut gates = vec![];
    let mut ends = vec![Complement::Public; n];
    let (indices, count, run) = if p.method.variable() {
        let code = variable::code(p.method);
        // Column d has its nominal prefix sum plus f[d] reachable keys.
        // Sort columns separately and pool just their uncertain boundaries.
        let mut indices = vec![];
        let mut lo = 0;
        for (d, &c) in p.counts[..p.last()].iter().enumerate() {
            lo += c;
            let hi = lo + if d + 1 == p.last() { 0 } else { code.limit };
            let index = |i| i * run + (p.last() - 1 - d);
            let (comparators, order) = column(p.n, lo, hi, p.method.compact());
            for (i, j) in comparators {
                gates.push((index(i), index(j)));
            }
            for &i in &order[..lo] {
                ends[index(i)] = Complement::Secret;
            }
            indices.extend(order[lo..hi].iter().copied().map(index));
        }
        (indices, code.extra, code.limit)
    } else {
        ((0..n).collect(), total, run)
    };
    // With a fixed total, a missing key at index i of one sorted half is
    // certified by an available key at count - 1 - i in the other half.
    let n = indices.len();
    let cut = n / 2;
    for (start, size, other) in [(0, cut, cut), (cut, n - cut, 0)] {
        let lo = count.saturating_sub(n - size);
        let hi = count.min(size);
        for (i, j) in selection(size, lo, hi, run, start) {
            gates.push((indices[start + i], indices[start + j]));
        }
        for i in 0..hi {
            ends[indices[start + i]] = if i < lo {
                Complement::Secret
            } else {
                Complement::From(indices[other + count - 1 - i])
            };
        }
    }
    let mut terminal = vec![false; gates.len()];
    if p.method.compact_decoder() {
        let mut unused: Vec<bool> = ends
            .iter()
            .map(|e| matches!(e, Complement::Secret))
            .collect();
        for e in &ends {
            if let Complement::From(i) = e {
                unused[*i] = false;
            }
        }
        for (g, &(i, j)) in gates.iter().enumerate().rev() {
            terminal[g] = unused[i];
            unused[i] = false;
            unused[j] = false;
        }
    }
    Network {
        count: total,
        gates,
        terminal,
        ends,
    }
}

// Partition the digit range into runs of equal wire values. Every wire
// starts at zero, so consecutive runs select alternating labels.
fn intervals(p: &Profile) -> Vec<Vec<(usize, usize)>> {
    let mut runs = vec![vec![]; p.width()];
    for (bit, ranges) in runs.iter_mut().enumerate() {
        let mut lo = 0;
        for d in 1..=p.last() {
            if (p.wire_digit(d) ^ p.wire_digit(d - 1)) & (1 << bit) != 0 {
                ranges.push((lo, d - 1));
                lo = d;
            }
        }
        ranges.push((lo, p.last()));
    }
    runs
}

/// Three rows per ordinary comparator and one per digit-bit interval.
pub(crate) fn table_rows(p: &Profile) -> usize {
    let gates: usize = groups(p)
        .iter()
        .map(|g| network(p, g).terminal.iter().filter(|&&v| !v).count())
        .sum();
    let rows: usize = intervals(p).iter().map(Vec::len).sum();
    3 * gates + p.n * rows
}

struct Tape<'a> {
    data: Vec<Key>,
    source: &'a [Key],
    offset: usize,
}
impl Tape<'_> {
    fn row(&mut self, write: Option<Key>) -> Result<Key> {
        if let Some(k) = write {
            self.data.push(k);
            Ok(k)
        } else {
            let k = *self
                .source
                .get(self.offset)
                .context("truncated translation tape")?;
            self.offset += 1;
            Ok(k)
        }
    }
}
fn threshold(
    prefix: &[u8],
    mut pos: Vec<Option<Key>>,
    net: Network,
    seed: Option<&Key>,
    t: &mut Tape,
) -> Result<Vec<Option<Key>>> {
    let n = pos.len();
    let Network {
        count,
        gates,
        terminal,
        ends,
    } = net;
    let mut history = Vec::with_capacity(gates.len());
    for (g, (i, j)) in gates.into_iter().enumerate() {
        let id = idx(g);
        let (a, b) = (pos[i], pos[j]);
        if terminal[g] {
            // Only presence is consumed by the cardinality check.
            pos[i] = a.or(b);
        } else {
            let h = a.map(|k| hash(&[prefix, &id, b"h", &k]));
            let o = b.map(|k| hash(&[prefix, &id, b"o", &k]));
            let row = t.row(seed.map(|_| xor(h.unwrap(), o.unwrap())))?;
            pos[i] = h.or_else(|| o.map(|v| xor(row, v)));
        }
        pos[j] = a.zip(b).map(|(x, y)| hash(&[prefix, &id, b"l", &x, &y]));
        history.push((i, j, a, b));
    }
    if seed.is_none() {
        ensure!(
            pos.iter().flatten().count() == count,
            "incorrect cardinality"
        );
    }
    let mut zeros = Vec::with_capacity(n);
    for (i, end) in ends.into_iter().enumerate() {
        let e = idx(i);
        let z = match end {
            Complement::Secret => seed.map(|s| hash(&[prefix, b"E", &e, b"S", s])),
            Complement::Public => Some(hash(&[prefix, b"E", &e, b"P"])),
            Complement::From(j) => pos[j].map(|k| hash(&[prefix, b"E", &e, b"C", &k])),
        };
        ensure!(
            seed.is_some() || z.is_some() != pos[i].is_some(),
            "incorrect threshold boundary"
        );
        zeros.push(z);
    }
    for (g, (i, j, a, b)) in history.into_iter().enumerate().rev() {
        let id = idx(g);
        let (high, low) = (zeros[i], zeros[j]);
        for (index, plain, pad, other) in [(i, b"a", b"A", b), (j, b"b", b"B", a)] {
            let mask = low
                .zip(other)
                .map(|(v, k)| hash(&[prefix, &id, pad, &v, &k]));
            if terminal[g] {
                zeros[index] = mask;
                continue;
            }
            let z = high.map(|v| hash(&[prefix, &id, plain, &v]));
            let row = t.row(seed.map(|_| xor(z.unwrap(), mask.unwrap())))?;
            zeros[index] = z.or_else(|| mask.map(|m| xor(row, m)));
        }
    }
    Ok(zeros)
}
fn translate(
    ctx: &Key,
    p: &Profile,
    keys: &Available,
    pairs: Option<&[Vec<Pair>]>,
    ds: &[usize],
    seed: Option<&Key>,
    t: &mut Tape,
) -> Result<Vec<Key>> {
    let groups = groups(p);
    let hist: Vec<_> = p.counts.iter().flat_map(|&c| idx(c)).collect();
    let sort = hash(&[b"Clementine/sorting-translation/v1", ctx, &hist]);
    let code: Vec<u8> = if p.method == Method::Mixed {
        FIXED
            .into_iter()
            .chain(PAIRS.into_iter().flat_map(|(u, v, d)| [u, v, d]))
            .map(|k| k as u8)
            .collect()
    } else if p.method.compact() {
        b"compact-gray/v1".to_vec()
    } else if p.method.variable() {
        b"variable-gray/v1".to_vec()
    } else if matches!(p.method, Method::Tail { .. }) {
        b"compact-tail-gray/v1".to_vec()
    } else if matches!(p.method, Method::Short { .. }) {
        b"short-gray/v1".to_vec()
    } else {
        vec![]
    };
    let layout: Vec<u8> = groups
        .iter()
        .flat_map(|g| std::iter::once(g.len() as u8).chain(g.iter().map(|&v| v as u8)))
        .collect();
    let base = hash(&[
        b"Clementine/pooled-complements/v1",
        &sort,
        &idx(code.len()),
        &code,
        &layout,
    ]);
    let mut zeros = vec![vec![]; p.last()];
    for (ix, g) in groups.iter().enumerate() {
        let mut desc = g.clone();
        desc.sort_unstable_by(|a, b| b.cmp(a));
        let pos = keys
            .iter()
            .flat_map(|row| desc.iter().map(|&d| row[d]))
            .collect();
        let prefix = [&base[..], b"T", &(ix as u16).to_be_bytes()].concat();
        let flat = threshold(&prefix, pos, network(p, g), seed, t)?;
        for (j, &k) in desc.iter().enumerate() {
            zeros[k] = flat[j..].iter().step_by(g.len()).copied().collect();
        }
    }
    let runs = intervals(p);
    let mut active = vec![];
    for (i, row) in keys.iter().enumerate() {
        for (bit, ranges) in runs.iter().enumerate() {
            for (run, &(lo, hi)) in ranges.iter().enumerate() {
                let selected = pairs.is_none() && (lo..=hi).contains(&ds[i]);
                let pad = if pairs.is_some() || selected {
                    let upper = row[hi].context("missing upper key")?;
                    let lower = if lo > 0 {
                        Some(zeros[lo - 1][i].context("missing complementary key")?)
                    } else {
                        None
                    };
                    Some(hash(&[
                        &base,
                        b"I",
                        &idx(i),
                        &(bit as u16).to_be_bytes(),
                        &idx(run),
                        &upper,
                        lower.as_ref().map_or(&[][..], |v| &v[..]),
                    ]))
                } else {
                    None
                };
                let cipher = t.row(pairs.map(|pairs| xor(pairs[i][bit][run & 1], pad.unwrap())))?;
                if selected {
                    active.push(xor(cipher, pad.unwrap()));
                }
            }
        }
    }
    Ok(active)
}
pub fn generate(
    ctx: &Key,
    p: &Profile,
    chains: &Keys,
    pairs: &[Vec<Pair>],
    seed: &Key,
) -> Result<(Pins, Vec<Key>)> {
    let keys: Available = chains
        .iter()
        .enumerate()
        .map(|(i, row)| {
            row.iter()
                .skip(p.prefix())
                .enumerate()
                .map(|(d, k)| Some(node(ctx, i, d, k)))
                .collect()
        })
        .collect();
    let pins = keys
        .iter()
        .map(|row| row.iter().map(|k| pin(k.unwrap())).collect())
        .collect();
    let mut tape = Tape {
        data: vec![],
        source: &[],
        offset: 0,
    };
    translate(ctx, p, &keys, Some(pairs), &[], Some(seed), &mut tape)?;
    Ok((pins, tape.data))
}
pub fn recover(
    ctx: &Key,
    p: &Profile,
    pins: &Pins,
    table: &[Key],
    op: &Opening,
) -> Result<Vec<Key>> {
    ensure!(
        pins.len() == p.n && pins.iter().all(|row| row.len() == p.last() + 1),
        "wrong node pin dimensions"
    );
    ensure!(
        op.digits.len() == p.n
            && op.suffix.len() == p.n
            && op
                .digits
                .iter()
                .zip(&op.suffix)
                .all(|(&d, row)| { d <= p.last() && row.len() == p.last() + 1 - d }),
        "opening does not match converter dimensions"
    );
    let mut keys = vec![];
    for (i, row) in op.suffix.iter().enumerate() {
        let mut v = vec![None; op.digits[i]];
        for (j, n) in row.iter().enumerate() {
            let d = op.digits[i] + j;
            let k = node(ctx, i, d, n);
            ensure!(pin(k) == pins[i][d], "incorrect node pin");
            v.push(Some(k));
        }
        keys.push(v);
    }
    let mut tape = Tape {
        data: vec![],
        source: table,
        offset: 0,
    };
    let active = translate(ctx, p, &keys, None, &op.digits, None, &mut tape)?;
    ensure!(tape.offset == table.len(), "extra translation rows");
    Ok(active)
}
#[cfg(test)]
mod tests {
    use super::{GROUPS, intervals};
    use crate::codec::{Method, Profile, mixed_counts};

    #[test]
    fn gray_intervals_release_the_digit_bits_once() {
        for m in [Method::Variable, Method::Compact] {
            let p = Profile::new(m).unwrap();
            let runs = intervals(&p);
            assert_eq!(
                runs.iter().map(Vec::len).sum::<usize>(),
                p.width() + p.last()
            );
            for d in 0..=p.last() {
                let gray = p.wire_digit(d);
                assert_eq!(gray.count_ones() as usize % 2, d % 2);
                for (bit, intervals) in runs.iter().enumerate() {
                    let mut hits = intervals
                        .iter()
                        .enumerate()
                        .filter(|&(_, &(lo, hi))| lo <= d && d <= hi);
                    assert_eq!(hits.next().unwrap().0 & 1, (gray >> bit) & 1);
                    assert!(hits.next().is_none());
                }
            }
        }
    }
    #[test]
    fn pooled_cardinalities_are_invariant_under_each_mixed_toggle() {
        let cardinalities = |mask| {
            let counts = mixed_counts(mask);
            GROUPS
                .iter()
                .map(|g| {
                    g.iter()
                        .map(|&d| counts[..=d].iter().sum::<usize>())
                        .sum::<usize>()
                })
                .collect::<Vec<_>>()
        };
        let mut covered = GROUPS.concat();
        covered.sort_unstable();
        assert_eq!(covered, (0..45).collect::<Vec<_>>());
        let initial = cardinalities(0);
        for bit in 0..15 {
            assert_eq!(cardinalities(1 << bit), initial);
        }
    }

    #[test]
    fn bounded_columns_sort_every_small_binary_input() {
        for n in 1usize..=12 {
            for lo in 0..=n {
                for hi in lo..=n.min(lo + 5) {
                    for compact in [false, true] {
                        let (gates, order) = super::column(n, lo, hi, compact);
                        let mut sorted = order.clone();
                        sorted.sort_unstable();
                        assert_eq!(sorted, (0..n).collect::<Vec<_>>());
                        for input in 0..1usize << n {
                            let count = input.count_ones() as usize;
                            if !(lo..=hi).contains(&count) {
                                continue;
                            }
                            let mut v = input;
                            for &(i, j) in &gates {
                                if (v >> i) & 1 == 0 && (v >> j) & 1 != 0 {
                                    v ^= (1 << i) | (1 << j);
                                }
                            }
                            for (i, &wire) in order.iter().enumerate() {
                                assert_eq!((v >> wire) & 1, usize::from(i < count));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn small_base_network_is_a_sorter() {
        for n in [15, 16] {
            let mut gates = vec![];
            let order = super::bounded_sort(0, n, n, true, &mut gates);
            assert_eq!(order, (0..n).collect::<Vec<_>>());
            for input in 0u32..1 << n {
                let mut value = input;
                for &(i, j) in &gates {
                    if (value >> i) & 1 == 0 && (value >> j) & 1 != 0 {
                        value ^= (1 << i) | (1 << j);
                    }
                }
                assert_eq!(value, (1 << input.count_ones()) - 1);
            }
        }
    }

    #[test]
    fn every_compact_column_boundary_sorts() {
        use rand::{SeedableRng, rngs::StdRng, seq::SliceRandom};
        let mut rng = StdRng::seed_from_u64(144);
        let p = Profile::new(Method::Compact).unwrap();
        let mut prefix = 0;
        for (d, &c) in p.counts[..p.last()].iter().enumerate() {
            prefix += c;
            let hi = prefix + if d + 1 == p.last() { 0 } else { 5 };
            let (gates, order) = super::column(p.n, prefix, hi, true);
            let mut sorted = order.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..p.n).collect::<Vec<_>>());
            for count in prefix..=hi {
                let mut inputs = vec![false; p.n];
                inputs[..count].fill(true);
                for _ in 0..4 {
                    inputs.shuffle(&mut rng);
                    for &(i, j) in &gates {
                        if !inputs[i] && inputs[j] {
                            inputs.swap(i, j);
                        }
                    }
                    for (i, &index) in order.iter().enumerate() {
                        assert_eq!(inputs[index], i < count, "column {d}, count {count}");
                    }
                }
            }
        }
    }
}
