//! Boolean rank decoder shared by the garbler and evaluator. Wires are little-endian.
use crate::{
    codec::{Method, OFFSETS, Profile, choose, mixed_counts},
    variable::{self, Stage},
};
use num_bigint::BigUint as Big;
use num_integer::Integer;
use num_traits::{One, Zero};
use std::collections::HashMap;
/// Zero and one are constants. Higher IDs encode a wire index and an inversion bit.
pub type Wire = u32;
pub type Word = Vec<Wire>;
#[derive(Clone, Copy)]
pub enum Gate {
    Xor(Wire, Wire),
    And(Wire, Wire),
}
pub struct Circuit {
    pub inputs: usize,
    pub gates: Vec<Gate>,
    pub outputs: Word,
}
fn word(v: usize, w: usize) -> Word {
    (0..w)
        .map(|i| u32::from(i < usize::BITS as usize && (v >> i) & 1 != 0))
        .collect()
}
fn resize(v: &[Wire], w: usize) -> Word {
    let mut out = v.to_vec();
    out.resize(w, 0);
    out
}
fn shifted(v: &[Wire], shift: usize, width: usize) -> Word {
    let mut out = vec![0; shift];
    out.extend(v);
    out.resize(width, 0);
    out
}
fn bitlen(n: usize) -> usize {
    (usize::BITS - n.leading_zeros()) as usize
}
pub fn merge_gates(n: usize, size: usize) -> Vec<(usize, usize)> {
    fn emit(n: usize, size: usize, start: usize, stride: usize, g: &mut Vec<(usize, usize)>) {
        let step = stride * 2;
        if step < size {
            emit(n, size, start, step, g);
            emit(n, size, start + stride, step, g);
            for a in (start + stride..start + size - stride).step_by(step) {
                if a + stride < n {
                    g.push((a, a + stride));
                }
            }
        } else if start + stride < n {
            g.push((start, start + stride));
        }
    }
    let mut g = vec![];
    if size > 1 {
        emit(n, size, 0, 1, &mut g);
    }
    g
}
impl Circuit {
    fn gate(&mut self, g: Gate) -> Wire {
        self.gates.push(g);
        ((self.inputs + self.gates.len()) * 2) as Wire
    }
    fn xor(&mut self, a: Wire, b: Wire) -> Wire {
        if a < 2 {
            return b ^ a;
        }
        if b < 2 {
            return a ^ b;
        }
        self.gate(Gate::Xor(a, b))
    }
    fn and(&mut self, a: Wire, b: Wire) -> Wire {
        if a == 0 || b == 0 {
            return 0;
        }
        if a == 1 {
            return b;
        }
        if b == 1 {
            return a;
        }
        self.gate(Gate::And(a, b))
    }
    fn mux(&mut self, s: Wire, a: Wire, b: Wire) -> Wire {
        let d = self.xor(a, b);
        let t = self.and(s, d);
        self.xor(b, t)
    }
    fn add(&mut self, a: &[Wire], b: &[Wire], mut carry: Wire) -> (Word, Wire) {
        debug_assert_eq!(a.len(), b.len());
        let mut sum = vec![];
        for (&x, &y) in a.iter().zip(b) {
            let xy = self.xor(x, y);
            sum.push(self.xor(xy, carry));
            let xc = self.xor(x, carry);
            let m = self.and(xy, xc);
            carry = self.xor(x, m);
        }
        (sum, carry)
    }
    fn lut(&mut self, sel: &[Wire], tables: &[Big]) -> Word {
        fn wire(
            c: &mut Circuit,
            sel: &[Wire],
            t: Big,
            cache: &mut HashMap<(usize, Big), Wire>,
        ) -> Wire {
            if t.is_zero() {
                return 0;
            }
            let k = (sel.len(), t.clone());
            if let Some(v) = cache.get(&k) {
                return *v;
            }
            let v = if t.bit(0) {
                let mask = (Big::one() << (1usize << sel.len())) - 1u8;
                wire(c, sel, mask ^ t, cache) ^ 1
            } else {
                let half = 1usize << (sel.len() - 1);
                let a = &t & ((Big::one() << half) - 1u8);
                let b = t >> half;
                let lower = wire(c, &sel[..sel.len() - 1], a.clone(), cache);
                if a == b {
                    lower
                } else {
                    let upper = wire(c, &sel[..sel.len() - 1], b, cache);
                    c.mux(sel[sel.len() - 1], upper, lower)
                }
            };
            cache.insert(k, v);
            v
        }
        let mut cache = HashMap::new();
        tables
            .iter()
            .map(|v| wire(self, sel, v.clone(), &mut cache))
            .collect()
    }
    // Many wide, public tables share one address. Decode the low bits to
    // one-hot wires once. A byte of a truth table selects an XOR of eight
    // mutually exclusive wires, so only the high bits need multiplexers.
    fn wide_lut(&mut self, sel: &[Wire], tables: &[Big], bound: Option<usize>) -> Word {
        // For bounded addresses, trading one-hot width against the number
        // of remaining multiplexers need only consider reachable blocks.
        let low = if let Some(n) = bound {
            let width = tables.iter().filter(|v| !v.is_zero()).count();
            (3..=sel.len())
                .min_by_key(|&l| (1usize << l) + (n.div_ceil(1 << l) - 1) * width)
                .unwrap()
        } else {
            (sel.len() + 5) / 2
        };
        let indicators = self.one_hot(&sel[..low], bound.is_some());
        let blocks = bound.unwrap_or(1 << sel.len()).div_ceil(indicators.len());
        self.select_blocks(&indicators, &sel[low..], blocks, tables)
    }
    fn one_hot(&mut self, sel: &[Wire], compact: bool) -> Word {
        let mut indicators = vec![1];
        for &bit in sel {
            let n = indicators.len();
            for i in 0..n {
                let high = if compact && i + 1 == n {
                    // The high indicators partition the addresses with bit set.
                    indicators[n..].iter().fold(bit, |w, &b| self.xor(w, b))
                } else {
                    self.and(indicators[i], bit)
                };
                indicators[i] = self.xor(indicators[i], high);
                indicators.push(high);
            }
        }
        indicators
    }
    fn select_blocks(
        &mut self,
        indicators: &[Wire],
        high: &[Wire],
        blocks: usize,
        tables: &[Big],
    ) -> Word {
        fn subset(c: &mut Circuit, cache: &mut [Wire; 256], inputs: &[Wire], mask: usize) -> Wire {
            if mask == 0 {
                return 0;
            }
            if cache[mask] == Wire::MAX {
                let tail = subset(c, cache, inputs, mask & (mask - 1));
                cache[mask] = c.xor(tail, inputs[mask.trailing_zeros() as usize]);
            }
            cache[mask]
        }
        let stride = indicators.len() / 8;
        let mut cache = vec![[Wire::MAX; 256]; stride];
        tables
            .iter()
            .map(|t| {
                let mut parts = vec![0; blocks];
                for (i, b) in t.to_bytes_le().into_iter().enumerate() {
                    if b == 0 {
                        continue;
                    }
                    let k = i % stride;
                    let term = subset(self, &mut cache[k], &indicators[k * 8..], b as usize);
                    parts[i / stride] = self.xor(parts[i / stride], term);
                }
                for &bit in high {
                    for i in 0..parts.len() / 2 {
                        parts[i] = self.mux(bit, parts[2 * i + 1], parts[2 * i]);
                    }
                    if !parts.len().is_multiple_of(2) {
                        let last = parts.len() - 1;
                        parts[last / 2] = parts[last];
                    }
                    parts.truncate(parts.len().div_ceil(2));
                }
                parts[0]
            })
            .collect()
    }
    // Merge sorted runs of (digit, complemented physical index), carrying each
    // occurrence’s position in the pool left after removing smaller digits.
    fn sorted_positions(&mut self, rows: &[Word], compact: bool) -> (Vec<Word>, Vec<Word>) {
        let levels = bitlen(rows.len() - 1);
        let mut keys: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(i, v)| [word((1 << levels) - 1 - i, levels), v.clone()].concat())
            .collect();
        let mut pos = vec![vec![]; rows.len()];
        for width in 1..=levels {
            let size = 1 << width;
            let half = size / 2;
            for lo in (0..rows.len()).step_by(size) {
                let n = size.min(rows.len() - lo);
                for (i, x) in pos[lo..lo + n].iter_mut().enumerate() {
                    x.push(0);
                    if i >= half {
                        *x = self.add(x, &word(i, width), 0).0;
                    }
                }
                if n <= half {
                    continue;
                }
                if compact {
                    // Each run is already in the required tie order. Prefer the
                    // right run on ties (its physical indices are larger), then
                    // the public rank in the run. Only the side bit is needed
                    // after the merge, for the pool-position correction below.
                    for (i, key) in keys[lo..lo + n].iter_mut().enumerate() {
                        key[..levels].copy_from_slice(&word(i ^ half, levels));
                    }
                }
                for (a, b) in merge_gates(n, size) {
                    let (i, j) = (a + lo, b + lo);
                    let mut swap = 0;
                    for (&x, &y) in keys[i].iter().zip(&keys[j]) {
                        let d = self.xor(x, y);
                        swap = self.mux(d, x, swap);
                    }
                    for fields in [&mut keys, &mut pos] {
                        for k in 0..fields[i].len() {
                            let (x, y) = (fields[i][k], fields[j][k]);
                            let d = self.xor(x, y);
                            let delta = self.and(swap, d);
                            fields[i][k] = self.xor(x, delta);
                            fields[j][k] = self.xor(y, delta);
                        }
                    }
                }
                for k in 0..n {
                    let right = keys[lo + k][width - 1] ^ 1;
                    let correction: Word = word(k.wrapping_neg(), width)
                        .into_iter()
                        .map(|b| if b != 0 { right } else { 0 })
                        .collect();
                    pos[lo + k] = self.add(&pos[lo + k], &correction, 0).0;
                }
            }
        }
        (keys, pos)
    }
    fn constant_rank(&mut self, rows: &[Word], p: &Profile) -> Word {
        let (_, pos) = self.sorted_positions(rows, p.method.compact_decoder());
        let mut end = p.n - p.counts[p.last()];
        let mut acc = vec![];
        let mut span = Big::one();
        for (n, count) in p.groups().rev() {
            let radix = choose(n, count);
            let width = (&radix - 1u8).bits() as usize;
            let mut local = vec![0; width];
            for (i, position) in pos[end - count..end].iter().rev().enumerate() {
                let selector = resize(position, bitlen(n));
                let values = if i == 0 {
                    resize(&selector, width)
                } else {
                    let t = bitmaps((0..1 << selector.len()).map(|x| choose(x, i + 1)), width);
                    self.lut(&selector, &t)
                };
                local = self.add(&local, &values, 0).0;
            }
            end -= count;
            span *= &radix;
            let width = (&span - 1u8).bits() as usize;
            let mut result = resize(&local, width);
            for j in 0..radix.bits() {
                if radix.bit(j) && !acc.is_empty() {
                    result = self.add(&result, &shifted(&acc, j as usize, width), 0).0;
                }
            }
            acc = result;
        }
        acc
    }
    fn less(&mut self, x: &[Wire], y: &[Wire]) -> Wire {
        let inv: Word = y.iter().map(|v| v ^ 1).collect();
        self.add(x, &inv, 1).1 ^ 1
    }

    // Bound each sorted boundary, then convert the unary excess to binary.
    // In a unary vector, bit j toggles at every multiple of 2^j.
    fn crossings(&mut self, keys: &[Word], p: &Profile) -> (Vec<Word>, Wire) {
        let levels = bitlen(p.n - 1);
        // The upper tail must consist entirely of the reserved omission digit.
        let mut valid = self.less(&keys[p.n - 1][levels..], &word(p.last() + 1, p.width()));
        let code = variable::code(p.method);
        let bits = bitlen(code.limit);
        let mut f = vec![word(0, bits)];
        let mut end = 0;
        for (d, s) in code.stages.iter().enumerate() {
            end += s.count;
            let upper = word(d + 1, p.width());
            let mut le = |k: usize| self.less(&keys[k][levels..], &upper);
            let before = if end == 0 { 1 } else { le(end - 1) };
            if d + 1 == p.last() {
                let after = le(end);
                valid = self.and(valid, before);
                valid = self.and(valid, after ^ 1);
                f.push(word(0, bits));
                continue;
            }
            if p.method.compact() {
                let unary: Word = (end..end + code.limit).map(&mut le).collect();
                let after = le(end + code.limit);
                valid = self.and(valid, before);
                valid = self.and(valid, after ^ 1);
                f.push(
                    (0..bits)
                        .map(|j| {
                            unary
                                .iter()
                                .skip((1 << j) - 1)
                                .step_by(1 << j)
                                .fold(0, |b, &v| self.xor(b, v))
                        })
                        .collect(),
                );
                continue;
            }
            // Keep the original gate numbering for existing sealed tapes.
            let [a, b, c] = [end, end + 1, end + 2].map(&mut le);
            let after = le(end + code.limit);
            valid = self.and(valid, before);
            valid = self.and(valid, after ^ 1);
            let ac = self.xor(a, c);
            f.push(vec![self.xor(ac, b), b]);
        }
        (f, valid)
    }

    // Combinadic rank of the positions occupied by one digit. Sorted equal
    // digits have decreasing physical indices, so read from their right edge.
    fn subset(
        &mut self,
        pos: &[Word],
        s: &Stage,
        incoming: &[Wire],
        next: &[Wire],
        compact: bool,
    ) -> Word {
        let bits = incoming.len();
        let mask = (1 << bits) - 1;
        let end = pos.len() - s.pool + s.count;
        let width = choose(s.pool, s.count + s.limit).bits() as usize;
        let mut local = vec![0; width];
        let flags = bitmaps(
            (0..1 << (2 * bits)).map(|i: usize| {
                let count = (s.count + (i >> bits)).saturating_sub(i & mask);
                Big::from((1 << count) - 1usize)
            }),
            s.count + s.limit,
        );
        let used = self.lut(&[incoming, next].concat(), &flags);
        let w = bitlen(s.pool - 1);
        let size = used.len();
        let mut rotated = vec![];
        if compact {
            // Shift the entire candidate window once. For a used term i,
            // 0 <= count + next - 1 - i < size, so wraparound only
            // affects terms that are masked out below.
            let base = end - s.count;
            rotated = pos[base..base + size].to_vec();
            for (j, &bit) in next.iter().enumerate() {
                let prev = rotated;
                rotated = (0..size)
                    .map(|i| {
                        let other = (i + (1 << j)) % size;
                        (0..w)
                            .map(|k| self.mux(bit, prev[other][k], prev[i][k]))
                            .collect()
                    })
                    .collect();
            }
        }
        for (i, &keep) in used.iter().enumerate() {
            let selected: Word = (0..w)
                .map(|bit| {
                    if compact {
                        return self.and(keep, rotated[(size + s.count - 1 - i) % size][bit]);
                    }
                    let mut choices: Word = (0..1 << bits)
                        .map(|k| {
                            if k > s.limit {
                                0
                            } else {
                                (end + k).checked_sub(i + 1).map_or(0, |j| pos[j][bit])
                            }
                        })
                        .collect();
                    for &control in next {
                        for j in 0..choices.len() / 2 {
                            choices[j] = self.mux(control, choices[2 * j + 1], choices[2 * j]);
                        }
                        choices.truncate(choices.len() / 2);
                    }
                    self.and(keep, choices[0])
                })
                .collect();
            let term = if i == 0 {
                resize(&selected, width)
            } else {
                let bound = compact.then_some(s.pool);
                let t = bitmaps(
                    (0..bound.unwrap_or(1 << w)).map(|x| choose(x, i + 1)),
                    width,
                );
                self.wide_lut(&selected, &t, bound)
            };
            local = self.add(&local, &term, 0).0;
        }
        local
    }

    fn variable_rank(&mut self, rows: &[Word], p: &Profile) -> (Word, Wire) {
        let (keys, pos) = self.sorted_positions(rows, p.method.compact());
        let (f, mut valid) = self.crossings(&keys, p);
        let mut result = vec![];
        let code = variable::code(p.method);
        let mut carry = word(0, code.precision);
        let mut left = word(0, bitlen(code.extra));
        for (d, s) in code.stages.iter().enumerate().rev() {
            let (incoming, next) = (&f[d], &f[d + 1]);
            let (sum, overflow) = self.add(&left, &resize(next, left.len()), 0);
            valid = self.and(valid, overflow ^ 1);
            left = sum;
            let local = self.subset(&pos, s, incoming, next, p.method.compact());
            // Address the same integer tables as the clear decoder. Zero
            // capacity or zero radix denotes an excluded state or transition.
            let qbits = bitlen(s.span - 1);
            let relative = if p.method.compact() {
                // The retained interval never wraps. A value below the
                // start underflows into the high bits and is rejected too.
                let (q, _) = self.add(&left, &word(s.start.wrapping_neg(), left.len()), 0);
                for &high in &q[qbits..] {
                    valid = self.and(valid, high ^ 1);
                }
                q[..qbits].to_vec()
            } else {
                left.clone()
            };
            let state = [&relative[..], incoming].concat();
            let address = [&state[..], next].concat();
            let width = local.len() + code.precision + 1;
            let cap = bitmaps(
                (0..1 << state.len()).map(|x: usize| {
                    let q = s.start + (x & ((1 << qbits) - 1));
                    Big::from(if q <= code.extra {
                        s.capacity(x >> qbits, q)
                    } else {
                        0
                    })
                }),
                width - s.shift,
            );

            // The compact product uses its small list of possible radices
            // directly. Only the branch validity bit depends on q.
            let base_width = if p.method.compact() { 1 } else { local.len() };
            let data = bitmaps(
                (0..1 << address.len()).map(|x: usize| {
                    let q = s.start + (x & ((1 << qbits) - 1));
                    let a = x >> qbits;
                    if q > code.extra {
                        return Big::zero();
                    }
                    let branch = s.branch(a & ((1 << incoming.len()) - 1), q, a >> incoming.len());
                    let r = if p.method.compact() {
                        u128::from(branch.radix != 0)
                    } else {
                        branch.radix
                    };
                    (Big::from(branch.offset) << base_width) | Big::from(r)
                }),
                width + base_width,
            );
            let (capacity, lookup) = if p.method.compact() {
                // Reuse the same state indicators for both tables. The unary
                // crossing count can only select blocks 0 through limit.
                // Decode the incoming count first so the unreachable
                // prefixes 6 and 7 disappear when unused gates are trimmed.
                let by_sum = self.one_hot(&[incoming, &relative[..]].concat(), true);
                let indicators: Word = (0..by_sum.len())
                    .map(|i| {
                        let q = i & ((1 << qbits) - 1);
                        by_sum[(q << incoming.len()) | (i >> qbits)]
                    })
                    .collect();
                (
                    self.select_blocks(&indicators, &[], 1, &cap),
                    self.select_blocks(&indicators, next, s.limit + 1, &data),
                )
            } else {
                (
                    self.wide_lut(&state, &cap, None),
                    self.wide_lut(&address, &data, None),
                )
            };
            let (radix, offset) = lookup.split_at(base_width);
            let missing = radix.iter().fold(1, |w, &v| self.and(w, v ^ 1));
            valid = self.and(valid, missing ^ 1);
            let product = if p.method.compact() {
                self.product(&carry, s, code.stages.get(d + 1), incoming, next)
            } else {
                self.mul(&carry, radix)
            };
            let v = self.add(&resize(&product, width), offset, 0).0;
            let value = self.add(&v, &resize(&local, width), 0).0;
            let fits = self.less(&value[s.shift..], &capacity);
            valid = self.and(valid, fits);
            result.extend_from_slice(&value[..s.shift]);
            carry = if d == 0 {
                value
            } else {
                resize(&value[s.shift..], code.precision)
            };
        }
        let total = self.equal_constant(&left, code.extra);
        valid = self.and(valid, total);
        result.extend(carry);
        (result, valid)
    }
    fn equal_constant(&mut self, v: &[Wire], n: usize) -> Wire {
        v.iter()
            .zip(word(n, v.len()))
            .fold(1, |w, (&a, b)| self.and(w, a ^ b ^ 1))
    }
    // Each term selects a public bit vector. Evaluate many XORs of the
    // same signals by caching the subset sums in groups of five.
    fn linear_rows(&mut self, terms: &[(Wire, u128)], width: usize) -> Word {
        let mut result = vec![0; width];
        for chunk in terms.chunks(5) {
            let mut sums = [0; 32];
            for (j, &(signal, _)) in chunk.iter().enumerate() {
                for k in 0..1 << j {
                    sums[k + (1 << j)] = self.xor(sums[k], signal);
                }
            }
            for (i, bit) in result.iter_mut().enumerate() {
                let mask = chunk
                    .iter()
                    .enumerate()
                    .fold(0, |m, (j, (_, coefficient))| {
                        m | (((coefficient >> i) & 1) as usize) << j
                    });
                *bit = self.xor(*bit, sums[mask]);
            }
        }
        result
    }

    // Only the two boundary counts determine the binomial radix R.
    // Modified Booth recoding only needs magnitudes R and 2R. For a
    // bit pair (lo, hi) and the preceding high bit p, its signed digit
    // is lo + p - 2*hi. The final high bit supplies the top correction.
    fn product(
        &mut self,
        carry: &[Wire],
        s: &Stage,
        child: Option<&Stage>,
        incoming: &[Wire],
        next: &[Wire],
    ) -> Word {
        // The terminal carry is zero. At all other stages the child
        // capacity check already rejects out-of-range carries, so public
        // per-radix maxima suffice even when the selector is secret.
        let Some(child) = child else { return vec![] };
        let select = [incoming, next].concat();
        let mut radices = vec![];
        let mut maxima = vec![];
        let mut flags: Vec<Big> = vec![];
        for a in 0..=s.limit {
            for b in 0..=s.limit {
                let Some((r, max)) = (s.start..s.start + s.span)
                    .filter_map(|q| {
                        let r = s.branch(a, q, b).radix;
                        (r != 0).then(|| (r, child.capacity(b, q - b) - 1))
                    })
                    .max()
                else {
                    continue;
                };
                let i = radices.iter().position(|&v| v == r).unwrap_or_else(|| {
                    radices.push(r);
                    maxima.push(0);
                    flags.push(Big::zero());
                    flags.len() - 1
                });
                maxima[i] = maxima[i].max(max);
                flags[i].set_bit((a | b << incoming.len()) as u64, true);
            }
        }
        let signals = self.lut(&select, &flags[1..]);
        let width = 128 - radices.iter().max().unwrap().leading_zeros() as usize;
        let largest = radices
            .iter()
            .zip(&maxima)
            .map(|(&r, &m)| r * m)
            .max()
            .unwrap();
        let bits = 128 - largest.leading_zeros() as usize;
        let mut acc = vec![0; bits];
        let mut end = 0;
        let (pairs, tail) = carry.as_chunks::<2>();
        assert!(tail.is_empty(), "base-four carry requires an even width");
        let mut prev = 0;
        for (j, &[lo, hi]) in pairs.iter().enumerate() {
            let start = 2 * j;
            if start >= bits {
                return acc;
            }
            let one = self.xor(lo, prev);
            let diff = self.xor(lo, hi);
            let two = self.and(one ^ 1, diff);
            let mut terms = vec![];
            for (shift, active) in [one, two].into_iter().enumerate() {
                terms.push((active, radices[0] << shift));
                for i in 1..radices.len() {
                    // A nonzero Booth digit needs at least one of the
                    // three bits starting at position max(0, 2j-1).
                    if maxima[i] >> start.saturating_sub(1) != 0 {
                        let w = self.and(signals[i - 1], active);
                        terms.push((w, (radices[i] ^ radices[0]) << shift));
                    }
                }
            }
            // After j pairs the partial sum equals R times the signed
            // low 2j bits of the carry. Extend by its sign up to the
            // maximum product width. All subsequent operations are modular.
            let range = start..(start + width + 2).min(bits);
            acc[end..range.end].fill(prev);
            end = range.end;
            let mut row = self.linear_rows(&terms, range.len());
            for bit in &mut row {
                *bit = self.xor(*bit, hi);
            }
            let sum = self.add(&acc[range.clone()], &row, hi).0;
            acc[range].copy_from_slice(&sum);
            prev = hi;
        }
        if carry.len() >= bits {
            return acc;
        }
        let mut terms = vec![(prev, radices[0])];
        for i in 1..radices.len() {
            if maxima[i] >> (carry.len() - 1) != 0 {
                terms.push((self.and(signals[i - 1], prev), radices[i] ^ radices[0]));
            }
        }
        let top = self.linear_rows(&terms, bits - carry.len());
        let sum = self.add(&acc[carry.len()..], &top, 0).0;
        acc[carry.len()..].copy_from_slice(&sum);
        acc
    }
    fn mul(&mut self, a: &[Wire], b: &[Wire]) -> Word {
        let width = a.len() + b.len();
        let mut acc = vec![0; width];
        for (j, &bit) in b.iter().enumerate() {
            let partial: Word = a.iter().map(|&x| self.and(x, bit)).collect();
            acc = self.add(&acc, &shifted(&partial, j, width), 0).0;
        }
        acc
    }
    fn div(&mut self, a: &[Wire], d: usize) -> Word {
        let shift = d.trailing_zeros() as usize;
        let a = &a[shift..];
        let d = d >> shift;
        if d == 1 {
            return a.to_vec();
        }
        let w = bitlen(d) + 1;
        let neg = word(d.wrapping_neg(), w);
        let mut rem = vec![0; w];
        let mut out = vec![];
        for &bit in a.iter().rev() {
            let trial = [&[bit][..], &rem[..w - 1]].concat();
            let (diff, ge) = self.add(&trial, &neg, 0);
            rem = diff
                .iter()
                .zip(trial)
                .map(|(&x, y)| self.mux(ge, x, y))
                .collect();
            out.push(ge);
        }
        out.reverse();
        out
    }
    fn mixed_rank(&mut self, rows: &[Word]) -> Word {
        let base = mixed_counts(0);
        let mut pivots = vec![None; 46];
        let reduce = |mut x: u64, mut mask: usize, pivots: &[Option<(u64, usize)>]| {
            for (j, p) in pivots.iter().enumerate().rev() {
                if x >> j & 1 != 0
                    && let Some((y, m)) = p
                {
                    x ^= y;
                    mask ^= m;
                }
            }
            (x, mask)
        };
        for i in 0..15 {
            let bits = mixed_counts(1 << i)
                .iter()
                .zip(&base)
                .enumerate()
                .fold(0, |v, (d, (a, b))| v | (((a ^ b) & 1) as u64) << d);
            let (v, m) = reduce(bits, 1 << i, &pivots);
            pivots[v.ilog2() as usize] = Some((v, m));
        }
        let tags: Vec<_> = (0..46).map(|d| reduce(1 << d, 0, &pivots).1).collect();
        let initial = tags
            .iter()
            .zip(base)
            .fold(0, |a, (&t, c)| if c % 2 != 0 { a ^ t } else { a });
        let lut = bitmaps(tags.into_iter().map(Big::from), 15);
        let mut mask = word(initial, 15);
        for row in rows {
            for (m, v) in mask.iter_mut().zip(self.lut(row, &lut)) {
                *m = self.xor(*m, v);
            }
        }
        let caps: Vec<_> = OFFSETS.windows(2).map(|w| &w[1] - &w[0]).collect();
        let unit = caps.iter().fold(Big::zero(), |v, c| v.gcd(c));
        let cap_bits = (caps.iter().max().unwrap() / &unit).bits() as usize;
        let fields: Vec<_> = OFFSETS
            .iter()
            .zip(caps)
            .map(|(o, c)| ((o / &unit) << cap_bits) | (c / &unit))
            .collect();
        let size = fields.iter().map(Big::bits).max().unwrap() as usize;
        let fields = self.lut(&mask, &bitmaps(fields.into_iter(), size));
        let width = OFFSETS.last().unwrap().bits() as usize;
        let mut expand = |part: &[Wire]| {
            let mut a = vec![0; width];
            for j in 0..unit.bits() {
                if unit.bit(j) {
                    a = self.add(&a, &shifted(part, j as usize, width), 0).0;
                }
            }
            a
        };
        let mut ways = expand(&fields[..cap_bits]);
        let mut value = expand(&fields[cap_bits..]);
        for (i, row) in rows[..rows.len() - 1].iter().enumerate() {
            let n = rows.len() - i;
            let w = bitlen(n);
            let mut same = word(1, w);
            let mut less = word(0, w);
            for other in &rows[i + 1..] {
                let (mut equal, mut smaller) = (1, 0);
                for (&a, &b) in row.iter().zip(other) {
                    let d = self.xor(a, b);
                    equal = self.and(equal, d ^ 1);
                    smaller = self.mux(d, a, smaller);
                }
                same = self.add(&same, &word(0, w), equal).0;
                less = self.add(&less, &word(0, w), smaller).0;
            }
            let mut bucket = |count: &[Wire]| {
                let v = self.mul(&ways, count);
                resize(&self.div(&v, n), width)
            };
            let add = bucket(&less);
            ways = bucket(&same);
            value = self.add(&value, &add, 0).0;
        }
        value
    }
    // Keep only the transitive fan-in of the funded outputs and validity
    // bit. This removes unused position bits, carry-outs and XOR subsets.
    fn trim(&mut self) {
        let first = self.inputs + 1;
        let mut ids = vec![0u32; first + self.gates.len()];
        for &w in &self.outputs {
            ids[(w / 2) as usize] = 1;
        }
        for (i, &gate) in self.gates.iter().enumerate().rev() {
            if ids[first + i] != 0 {
                let (Gate::Xor(a, b) | Gate::And(a, b)) = gate;
                ids[(a / 2) as usize] = 1;
                ids[(b / 2) as usize] = 1;
            }
        }
        for (i, id) in ids[..first].iter_mut().enumerate() {
            *id = (i * 2) as Wire;
        }
        let remap = |v: &[Wire], w: Wire| v[(w / 2) as usize] ^ (w & 1);
        let mut kept = 0;
        for i in 0..self.gates.len() {
            if ids[first + i] == 0 {
                continue;
            }
            ids[first + i] = ((first + kept) * 2) as Wire;
            self.gates[kept] = match self.gates[i] {
                Gate::Xor(a, b) => Gate::Xor(remap(&ids, a), remap(&ids, b)),
                Gate::And(a, b) => Gate::And(remap(&ids, a), remap(&ids, b)),
            };
            kept += 1;
        }
        self.gates.truncate(kept);
        for w in &mut self.outputs {
            *w = remap(&ids, *w);
        }
    }
    pub fn build(p: &Profile, width: usize) -> Self {
        let inputs = p.n * p.width();
        let mut c = Self {
            inputs,
            gates: vec![],
            outputs: vec![],
        };
        let mut rows: Vec<Word> = (0..p.n)
            .map(|i| {
                (0..p.width())
                    .map(|j| 2 * (1 + i * p.width() + j) as u32)
                    .collect()
            })
            .collect();
        // Convert Gray digits back to binary using only free XOR gates.
        if p.method.gray() {
            for row in &mut rows {
                for i in (0..row.len() - 1).rev() {
                    row[i] = c.xor(row[i], row[i + 1]);
                }
            }
        }
        let (v, mut valid) = match p.method {
            m if m.variable() => c.variable_rank(&rows, p),
            Method::Mixed => (c.mixed_rank(&rows), 1),
            _ => (c.constant_rank(&rows, p), 1),
        };
        assert!(width > 0 && width <= v.len());
        for &high in &v[width..] {
            valid = c.and(valid, high ^ 1);
        }
        c.outputs = v[..width].to_vec();
        c.outputs.push(valid);
        if p.method.compact_decoder() {
            c.trim();
        }
        c
    }
}
fn bitmaps(values: impl Iterator<Item = Big>, w: usize) -> Vec<Big> {
    let mut out = vec![Big::zero(); w];
    for (i, v) in values.enumerate() {
        for j in 0..v.bits().min(w as u64) {
            if v.bit(j) {
                out[j as usize].set_bit(i as u64, true);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn booth_products_at_each_branch_limit() {
        let code = variable::code(Method::Compact);
        let w = code.precision;
        let k = bitlen(code.limit);
        let inputs = w + 2 * k;
        let wires: Word = (1..=inputs).map(|i| (i * 2) as Wire).collect();
        for stages in code.stages.windows(2) {
            let (s, child) = (&stages[0], &stages[1]);
            let mut c = Circuit {
                inputs,
                gates: vec![],
                outputs: vec![],
            };
            c.outputs = c.product(
                &wires[..w],
                s,
                Some(child),
                &wires[w..w + k],
                &wires[w + k..],
            );
            c.trim();
            let mut cases = vec![];
            for a in 0..=s.limit {
                for b in 0..=s.limit {
                    for q in s.start..s.start + s.span {
                        let r = s.branch(a, q, b).radix;
                        if r == 0 {
                            continue;
                        }
                        let max = child.capacity(b, q - b) - 1;
                        // Include runs of ones, alternating signs and all
                        // carries at the truncation point of each child.
                        for carry in [
                            0,
                            max,
                            max.saturating_sub(1),
                            max & 0x5555555555,
                            max & 0xaaaaaaaaaa,
                        ] {
                            let address = (a | (b << k)) as u128;
                            cases.push(((address << w) | carry, r * carry));
                        }
                    }
                }
            }
            cases.sort_unstable();
            cases.dedup();
            // One u64 carries 64 independent Boolean evaluations.
            let mut v = Vec::with_capacity(1 + inputs + c.gates.len());
            for chunk in cases.chunks(64) {
                v.clear();
                v.push(0u64);
                for bit in 0..inputs {
                    v.push(
                        chunk
                            .iter()
                            .enumerate()
                            .fold(0, |z, (j, &(x, _))| z | (((x >> bit) & 1) as u64) << j),
                    );
                }
                let get =
                    |v: &[u64], w: Wire| v[(w / 2) as usize] ^ 0u64.wrapping_sub((w & 1) as u64);
                for gate in &c.gates {
                    v.push(match *gate {
                        Gate::Xor(a, b) => get(&v, a) ^ get(&v, b),
                        Gate::And(a, b) => get(&v, a) & get(&v, b),
                    });
                }
                for (j, &(_, expected)) in chunk.iter().enumerate() {
                    let value = c
                        .outputs
                        .iter()
                        .rev()
                        .fold(0u128, |z, &w| 2 * z + u128::from((get(&v, w) >> j) & 1));
                    assert_eq!(value, expected);
                }
            }
        }
    }
}
