//! Tapscript fragments and signer-side weight ceilings.
use crate::{
    Key,
    codec::{FIXED, Method, PAIRS, Profile, scriptnum},
    variable,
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
fn body(out: &mut Vec<u8>, p: &Profile, ends: &[Key], grouped: bool) {
    let guard: &[u8] = if p.method.guard() {
        &[0x82, 1, 32, 0x88]
    } else {
        &[]
    };
    if p.method.variable() {
        // Fixed pairs and shift selectors are already on the altstack.
        // Hash each mobile opening to its nominal endpoint, then allocate
        // a fixed number of additional hashes by rolling among the resulting digests.
        let c = variable::code(p.method);
        for &d in c.digits.iter().rev() {
            out.extend(guard);
            steps(out, p.last() + p.prefix() - d);
            out.push(0x6b);
        }
        out.extend(std::iter::repeat_n(0x6c, c.digits.len()));
        let moves = if grouped {
            variable::GROUPED.len()
        } else {
            c.shifts
        };
        for i in 0..moves {
            out.extend([0x6c, 0x7a]); // FROMALTSTACK ROLL
            steps(out, c.step(grouped, i));
        }
        out.extend(std::iter::repeat_n(0x6b, c.digits.len()));
    }
    for end in ends.iter().rev() {
        out.push(32);
        out.extend(end);
    }
    let take = &[0x6c, 0x7a, 0x6c, 0x82, 1, 32, 0x88];
    if p.method.variable() {
        // DEPTH 1SUB ROLL takes the oldest remaining selector. The following
        // ROLL removes an endpoint. All pending numeric selectors are needed:
        // consuming one as a digest would leave a 32-byte item as an index.
        for _ in &variable::code(p.method).digits {
            out.extend([0x74, 0x8c, 0x7a, 0x7a, 0x6c, 0x88]);
        }
        for d in variable::fixed(p) {
            out.extend([0x6c, 0x7a, 0x6c]);
            out.extend(guard);
            steps(out, p.last() + p.prefix() - d);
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
    if p.prefix() != 0 || p.method.variable() {
        return 1;
    }
    let items = 2 * (p.n - p.counts[p.last()]);
    (998 / items).min((999 - p.n) / items)
}
/// The universal leaf in the supplied roster order.
pub fn leaf(p: &Profile, rosters: &[Vec<Key>]) -> Result<Vec<u8>> {
    make_leaf(p, rosters, false)
}

/// Leaves are committed before the proof is known, in this order at
/// depths 1, 2, ... . A reserved sibling closes the last pair.
pub struct Leaf {
    pub script: Vec<u8>,
    pub items: usize,
    pub reverse: bool,
}
pub fn leaves(p: &Profile, rosters: &[Vec<Key>], mirror: bool) -> Result<Vec<Leaf>> {
    let fw = leaf(p, rosters)?;
    let items = p.witness_items() * rosters.len();
    let mut out = vec![];
    if mirror && let Some(items) = p.grouped_items() {
        out.push(Leaf {
            script: make_leaf(p, rosters, true)?,
            items,
            reverse: false,
        });
    }
    out.push(Leaf {
        script: fw,
        items,
        reverse: false,
    });
    if mirror {
        ensure!(
            p.method.mirrored() && rosters.len() == 1,
            "unexpected mirrored roster"
        );
        let reversed = rosters[0].iter().copied().rev().collect();
        out.push(Leaf {
            script: leaf(p, &[reversed])?,
            items,
            reverse: true,
        });
    }
    Ok(out)
}
fn make_leaf(p: &Profile, rosters: &[Vec<Key>], grouped: bool) -> Result<Vec<u8>> {
    ensure!(
        !rosters.is_empty()
            && rosters.len() <= max_slots(p)
            && rosters.iter().all(|e| e.len() == p.n),
        "invalid input rosters"
    );
    let items = if grouped {
        p.grouped_items().unwrap()
    } else {
        rosters.len() * p.witness_items()
    };
    let mut out = vec![0x74];
    out.extend(number(items));
    out.push(0x88);
    out.extend(std::iter::repeat_n(0x6b, initial_moves(p, items)));
    for ends in rosters {
        body(&mut out, p, ends, grouped);
    }
    out.push(0x51);
    Ok(out)
}
fn initial_moves(p: &Profile, items: usize) -> usize {
    if p.method.variable() {
        items - 2 * variable::code(p.method).digits.len()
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
        body(&mut fragment, p, &vec![[0; 32]; p.n], false);
        let shifts = if p.method.variable() {
            let c = variable::code(p.method);
            c.shifts * (1 + scriptnum(c.digits.len() - 1).len())
        } else {
            0
        };
        // The grouped leaf is optional for the signer. Budget the cheaper
        // universal presentation with both control blocks one level deeper.
        let extra_depth = usize::from(mirror && p.method.compact());
        let mut input = vec![0];
        for k in 1..=max_slots(p) {
            let items = p.witness_items() * k;
            let length = 3 + number(items).len() + initial_moves(p, items) + k * fragment.len();
            input.push(
                164 + compact_len(items + 2)
                    + k * (34 * m + paid + shifts)
                    + compact_len(length)
                    + length
                    + 66
                    + 32 * extra_depth,
            );
        }
        Self { input }
    }
}
pub fn tx_weight(inputs: &[usize]) -> usize {
    210 + 4 * compact_len(inputs.len()) + inputs.iter().sum::<usize>()
}
