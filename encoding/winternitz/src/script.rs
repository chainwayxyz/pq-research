//! Tapscript fragments and signer-side weight ceilings.
use crate::{
    Key,
    codec::{FIXED, Method, PAIRS, Profile, scriptnum},
    variable::{self, DOUBLES, MOBILE, SHIFTS},
};
use anyhow::{Result, ensure};
pub fn compact_len(n: usize) -> usize {
    match n {
        0..=252 => 1,
        253..=65535 => 3,
        65536..=0xffff_ffff => 5,
        _ => 9,
    }
}
fn number(n: usize) -> Vec<u8> {
    match n {
        0 => vec![0],
        1..=16 => vec![0x50 + n as u8],
        _ => {
            let x = scriptnum(n);
            [vec![x.len() as u8], x].concat()
        }
    }
}
fn steps(out: &mut Vec<u8>, n: usize) {
    out.extend(std::iter::repeat_n(0xaa, n / 2));
    if !n.is_multiple_of(2) {
        out.push(0xa8);
    }
}
fn body(out: &mut Vec<u8>, p: &Profile, ends: &[Key]) {
    let guard: &[u8] = if p.method.guard() {
        &[0x82, 1, 32, 0x88]
    } else {
        &[]
    };
    if p.method.variable() {
        // Fixed pairs and shift selectors are already on the altstack.
        // Hash each mobile opening to its nominal endpoint, then allocate
        // exactly EXTRA more hashes by rolling among the resulting digests.
        for d in (1..=MOBILE).rev() {
            out.extend(guard);
            steps(out, p.last() + 1 - d);
            out.push(0x6b);
        }
        out.extend(std::iter::repeat_n(0x6c, MOBILE));
        for i in 0..SHIFTS {
            out.extend([0x6c, 0x7a]); // FROMALTSTACK ROLL
            out.push(if i < DOUBLES { 0xaa } else { 0xa8 });
        }
        out.extend(std::iter::repeat_n(0x6b, MOBILE));
    }
    for end in ends.iter().rev() {
        out.push(32);
        out.extend(end);
    }
    let take = &[0x6c, 0x7a, 0x6c, 0x82, 1, 32, 0x88];
    if p.method.variable() {
        // DEPTH 1SUB ROLL takes the oldest remaining selector. The following
        // ROLL removes an endpoint. All MOBILE numeric selectors are needed:
        // consuming one as a digest would leave a 32-byte item as an index.
        for _ in 0..MOBILE {
            out.extend([0x74, 0x8c, 0x7a, 0x7a, 0x6c, 0x88]);
        }
        for d in variable::fixed(p) {
            out.extend([0x6c, 0x7a, 0x6c]);
            out.extend(guard);
            steps(out, p.last() + 1 - d);
            out.push(0x88);
        }
    } else if p.method == Method::Mixed {
        for d in FIXED {
            out.extend(take);
            steps(out, 45 - d);
            out.push(0x88);
        }
        for (u, v, d) in PAIRS {
            out.extend(take);
            steps(out, 45 - u);
            out.extend([0x6c, 0x52, 0xa4, 0x7a, 0x6c, 0x82, 1, 32, 0x88]);
            steps(out, 45 - v - d);
            out.extend([0x6e, 0x87, 0x63, 0x72, 0x68]);
            steps(out, d);
            out.extend([0x88, 0x88]);
        }
    } else {
        for (d, (_, n)) in p.groups().enumerate() {
            for _ in 0..n {
                out.extend(&take[..3]);
                out.extend(guard);
                steps(out, p.last() + p.prefix() - d);
                out.push(0x88);
            }
        }
    }
    let remainder = p.counts[p.last()];
    out.extend(std::iter::repeat_n(0x6d, remainder / 2));
    if !remainder.is_multiple_of(2) {
        out.push(0x75);
    }
}
pub fn max_slots(p: &Profile) -> usize {
    if p.prefix() != 0 {
        return 1;
    }
    let items = 2 * (p.n - p.counts[p.last()]);
    (998 / items).min((999 - p.n) / items)
}
pub fn leaf(p: &Profile, rosters: &[Vec<Key>]) -> Result<Vec<u8>> {
    ensure!(
        !rosters.is_empty()
            && rosters.len() <= max_slots(p)
            && rosters.iter().all(|e| e.len() == p.n),
        "invalid input rosters"
    );
    let items = rosters.len() * p.witness_items();
    let mut out = vec![0x74];
    out.extend(number(items));
    out.push(0x88);
    out.extend(std::iter::repeat_n(0x6b, initial_moves(p, items)));
    for ends in rosters {
        body(&mut out, p, ends);
    }
    out.push(0x51);
    Ok(out)
}
fn initial_moves(p: &Profile, items: usize) -> usize {
    if p.method.variable() {
        items - 2 * MOBILE
    } else {
        items
    }
}
pub struct Weights {
    pub input: Vec<usize>,
}
impl Weights {
    pub fn new(p: &Profile, mirror: bool) -> Self {
        let m = p.n - p.counts[p.last()];
        let selector: usize = (p.counts[p.last()]..p.n).map(|n| scriptnum(n).len()).sum();
        let paid = if mirror && p.method.mirrored() {
            let paired: usize = if p.method.variable() {
                (p.counts[p.last()]..p.n)
                    .map(|n| {
                        (0..=n)
                            .map(|x| scriptnum(x).len() + scriptnum(n - x).len())
                            .max()
                            .unwrap()
                    })
                    .sum()
            } else {
                p.groups()
                    .map(|(n, c)| {
                        c * (0..=n - c)
                            .map(|x| scriptnum(x).len() + scriptnum(n - c - x).len())
                            .max()
                            .unwrap()
                    })
                    .sum()
            };
            selector.min((paired + 32) / 2)
        } else {
            selector
        };
        let mut fragment = vec![];
        body(&mut fragment, p, &vec![[0; 32]; p.n]);
        let shifts = if p.method.variable() {
            SHIFTS * (1 + scriptnum(MOBILE - 1).len())
        } else {
            0
        };
        let mut input = vec![0];
        for k in 1..=max_slots(p) {
            let items = p.witness_items() * k;
            let length = 3 + number(items).len() + initial_moves(p, items) + k * fragment.len();
            input.push(
                164 + compact_len(items + 2)
                    + k * (34 * m + paid + shifts)
                    + compact_len(length)
                    + length
                    + 66,
            );
        }
        Self { input }
    }
}
pub fn tx_weight(inputs: &[usize]) -> usize {
    210 + 4 * compact_len(inputs.len()) + inputs.iter().sum::<usize>()
}
