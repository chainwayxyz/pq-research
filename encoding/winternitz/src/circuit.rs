//! Boolean rank decoder shared by the garbler and evaluator. Wires are little-endian.
use crate::codec::{Method, OFFSETS, Profile, choose, mixed_counts};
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
    // Merge sorted runs of (digit, complemented physical index), carrying each
    // occurrence’s position in the pool left after removing smaller digits.
    fn constant_rank(&mut self, rows: &[Word], p: &Profile) -> Word {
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
    pub fn build(p: &Profile, width: usize) -> Self {
        let inputs = p.n * p.width();
        let mut c = Self {
            inputs,
            gates: vec![],
            outputs: vec![],
        };
        let rows: Vec<_> = (0..p.n)
            .map(|i| {
                (0..p.width())
                    .map(|j| 2 * (1 + i * p.width() + j) as u32)
                    .collect()
            })
            .collect();
        let v = if p.method == Method::Mixed {
            c.mixed_rank(&rows)
        } else {
            c.constant_rank(&rows, p)
        };
        assert!(width > 0 && width <= v.len());
        let mut valid = 1;
        for &high in &v[width..] {
            valid = c.and(valid, high ^ 1);
        }
        c.outputs = v[..width].to_vec();
        c.outputs.push(valid);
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
