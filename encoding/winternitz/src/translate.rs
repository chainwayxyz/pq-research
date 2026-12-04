//! Fixed-cardinality threshold translation from authenticated chain suffixes to digit-bit labels.
use crate::{
    Key, Pair,
    circuit::merge_gates,
    codec::{FIXED, Keys, Method, Opening, PAIRS, Profile},
    hash, xor,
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
/// Keep only the comparators needed to determine a prefix or suffix of each child.
fn selection(n: usize, count: usize, run: usize) -> Vec<(usize, usize)> {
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
    let cut = n / 2;
    for (start, size) in [(0, cut), (cut, n - cut)] {
        if size == 0 {
            continue;
        }
        let mut net = vec![];
        sort(0, size.next_power_of_two(), size, run, start, &mut net);
        let hi = count.min(size);
        let lo = count.saturating_sub(n - size);
        let mut needed = vec![false; size];
        // The fixed total count determines the omitted positions.
        let range = if hi <= size - lo { 0..hi } else { lo..size };
        needed[range].fill(true);
        let mut keep = vec![];
        for (i, j) in net.into_iter().rev() {
            if needed[i] || needed[j] {
                needed[i] = true;
                needed[j] = true;
                keep.push((start + i, start + j));
            }
        }
        gates.extend(keep.into_iter().rev());
    }
    gates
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
    count: usize,
    run: usize,
    seed: Option<&Key>,
    t: &mut Tape,
) -> Result<Vec<Option<Key>>> {
    let n = pos.len();
    let gates = selection(n, count, run);
    let mut history = Vec::with_capacity(gates.len());
    for (g, (i, j)) in gates.into_iter().enumerate() {
        let id = idx(g);
        let (a, b) = (pos[i], pos[j]);
        let h = a.map(|k| hash(&[prefix, &id, b"h", &k]));
        let o = b.map(|k| hash(&[prefix, &id, b"o", &k]));
        let row = t.row(seed.map(|_| xor(h.unwrap(), o.unwrap())))?;
        pos[i] = h.or_else(|| o.map(|v| xor(row, v)));
        pos[j] = a.zip(b).map(|(x, y)| hash(&[prefix, &id, b"l", &x, &y]));
        history.push((i, j, a, b));
    }
    let cut = n / 2;
    if seed.is_none() {
        ensure!(
            pos.iter().flatten().count() == count
                && [&pos[..cut], &pos[cut..]]
                    .iter()
                    .all(|part| part.windows(2).all(|w| w[0].is_some() || w[1].is_none())),
            "incorrect cardinality"
        );
    }
    let mut zeros = vec![];
    for (size, other) in [(cut, cut), (n - cut, 0)] {
        for i in 0..size {
            let e = idx(zeros.len());
            let z = if i < count.saturating_sub(n - size) {
                seed.map(|s| hash(&[prefix, b"E", &e, b"S", s]))
            } else if i >= count.min(size) {
                Some(hash(&[prefix, b"E", &e, b"P"]))
            } else {
                pos[other + count - 1 - i].map(|k| hash(&[prefix, b"E", &e, b"C", &k]))
            };
            zeros.push(z);
        }
    }
    for (g, (i, j, a, b)) in history.into_iter().enumerate().rev() {
        let id = idx(g);
        let (high, low) = (zeros[i], zeros[j]);
        for (index, plain, pad, other) in [(i, b"a", b"A", b), (j, b"b", b"B", a)] {
            let z = high.map(|v| hash(&[prefix, &id, plain, &v]));
            let mask = low
                .zip(other)
                .map(|(v, k)| hash(&[prefix, &id, pad, &v, &k]));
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
    let groups: Vec<Vec<usize>> = if p.method == Method::Mixed {
        GROUPS.iter().map(|x| x.to_vec()).collect()
    } else {
        (0..p.last()).map(|i| vec![i]).collect()
    };
    let hist: Vec<_> = p.counts.iter().flat_map(|&c| idx(c)).collect();
    let sort = hash(&[b"Clementine/sorting-translation/v1", ctx, &hist]);
    let code: Vec<u8> = if p.method == Method::Mixed {
        FIXED
            .into_iter()
            .chain(PAIRS.into_iter().flat_map(|(u, v, d)| [u, v, d]))
            .map(|k| k as u8)
            .collect()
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
        let count = g
            .iter()
            .map(|&d| p.counts[..=d].iter().sum::<usize>())
            .sum();
        let mut desc = g.clone();
        desc.sort_unstable_by(|a, b| b.cmp(a));
        let pos = keys
            .iter()
            .flat_map(|row| desc.iter().map(|&d| row[d]))
            .collect();
        let prefix = [&base[..], b"T", &(ix as u16).to_be_bytes()].concat();
        let flat = threshold(&prefix, pos, count, g.len(), seed, t)?;
        for (j, &k) in desc.iter().enumerate() {
            zeros[k] = flat[j..].iter().step_by(g.len()).copied().collect();
        }
    }
    let mut active = vec![];
    for (i, row) in keys.iter().enumerate() {
        for bit in 0..p.width() {
            for run in 0..=(p.last() >> bit) {
                let selected = pairs.is_none() && run == ds[i] >> bit;
                let pad = if pairs.is_some() || selected {
                    let lo = run << bit;
                    let hi = (((run + 1) << bit) - 1).min(p.last());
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
    use super::GROUPS;
    use crate::codec::mixed_counts;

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
}
