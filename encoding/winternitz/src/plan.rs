//! The proof is one bit stream. A slot owns an exact bit range even at a transaction boundary.
use crate::{
    codec::{Method, Profile, distances, template},
    converter::Converter,
    direct::table_size,
    script::{Weights, leaves, tx_weight},
};
use anyhow::{Result, bail, ensure};
use num_bigint::BigUint as Big;
use num_traits::Zero;
use std::{collections::BTreeMap, collections::HashMap, sync::LazyLock};
pub const STANDARD: usize = 400_000;
pub const BLOCK_BUDGET: usize = 3_996_000;
#[derive(Clone, Copy, Debug)]
pub struct Slot {
    pub start: usize,
    pub bits: usize,
}
impl Slot {
    pub fn read(self, data: &[u8]) -> Result<Big> {
        ensure!(
            self.bits > 0
                && self
                    .start
                    .checked_add(self.bits)
                    .is_some_and(|end| end <= data.len().saturating_mul(8)),
            "invalid proof bit range"
        );
        let end = self.start + self.bits;
        let mut n = Big::from_bytes_be(&data[self.start / 8..end.div_ceil(8)]);
        n >>= (8 - end % 8) % 8;
        Ok(n % (Big::from(1u8) << self.bits))
    }
}
/// Bind each segment to its funded position. Confirmation order can differ from proof order.
pub struct Assembler {
    size: usize,
    segments: BTreeMap<usize, (usize, Big)>,
}
impl Assembler {
    pub fn new(bytes: usize) -> Result<Self> {
        Ok(Self {
            size: bytes
                .checked_mul(8)
                .ok_or_else(|| anyhow::anyhow!("proof too large"))?,
            segments: BTreeMap::new(),
        })
    }
    pub fn insert(&mut self, s: Slot, v: Big) -> Result<()> {
        ensure!(
            s.bits > 0
                && s.start.checked_add(s.bits).is_some_and(|n| n <= self.size)
                && v.bits() <= s.bits as u64,
            "invalid recovered range"
        );
        ensure!(
            !self.segments.contains_key(&s.start),
            "duplicate proof range"
        );
        self.segments.insert(s.start, (s.bits, v));
        Ok(())
    }
    pub fn finish(self) -> Result<Vec<u8>> {
        let mut data = vec![0; self.size / 8];
        let mut at = 0;
        for (offset, (width, v)) in self.segments {
            ensure!(at == offset, "missing or overlapping proof range");
            for i in (0..width).rev() {
                if v.bit(i as u64) {
                    data[at / 8] |= 1 << (7 - at % 8);
                }
                at += 1;
            }
        }
        ensure!(at == self.size, "incomplete proof");
        Ok(data)
    }
}
#[derive(Clone, Debug)]
pub struct Input {
    pub method: Method,
    pub slots: Vec<Slot>,
    pub mirror: bool,
    pub weight: usize,
}
pub type Plan = Vec<Vec<Input>>;
#[derive(Clone, Copy, Debug)]
pub enum Layout {
    Mirror,
    Compact,
    CompactStrict,
    Variable,
    Strict,
    Batch(Method),
    MixedDirect,
    Checkpoint,
}
impl std::str::FromStr for Layout {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "mirror" => Self::Mirror,
            "compact" => Self::Compact,
            "compact-strict" => Self::CompactStrict,
            "variable" => Self::Variable,
            "strict" => Self::Strict,
            "17-19" => Self::MixedDirect,
            "25-47" => Self::Checkpoint,
            _ => Self::Batch(s.parse()?),
        })
    }
}
pub fn totals(plan: &Plan) -> (usize, usize, usize) {
    let weights: Vec<_> = plan.iter().map(|tx| weight(tx)).collect();
    (
        plan.len(),
        weights.iter().sum(),
        weights.iter().map(|w| w.div_ceil(4)).sum(),
    )
}

fn weight(tx: &[Input]) -> usize {
    tx_weight(&tx.iter().map(|i| i.weight).collect::<Vec<_>>())
}

/// Greedy prediction for whole standard transactions in proof order, with
/// room for the coinbase. Actual miner ordering and competing transactions vary.
pub fn publication_blocks(plan: &Plan) -> usize {
    let mut blocks = 0;
    let mut used = 0;
    for tx in plan {
        let w = weight(tx);
        if used == 0 || used + w > BLOCK_BUDGET {
            blocks += 1;
            used = 0;
        }
        used += w;
    }
    blocks
}

/// When splitting a standard transaction lets another slot fit at a block
/// boundary, an additional transaction can be worth the small fee increase.
/// The slots, scripts and their funding requirements are unchanged.
pub fn pack_blocks(plan: Plan) -> Result<Plan> {
    let before = publication_blocks(&plan);
    if before < 2 {
        return Ok(plan);
    }
    let mut out = vec![];
    let mut tx = vec![];
    let mut used = 0;
    let mut sum = 0;
    for input in plan.iter().flatten() {
        let overhead = 210 + 4 * crate::script::compact_len(tx.len() + 1);
        let next = overhead + sum + input.weight;
        if !tx.is_empty() && (next > STANDARD || used + next > BLOCK_BUDGET) {
            used += weight(&tx);
            out.push(std::mem::take(&mut tx));
            sum = 0;
        }
        if tx.is_empty() {
            let single = tx_weight(&[input.weight]);
            ensure!(single <= STANDARD, "one input exceeds the standard limit");
            if used + single > BLOCK_BUDGET {
                used = 0;
            }
        }
        sum += input.weight;
        tx.push(input.clone());
    }
    if !tx.is_empty() {
        out.push(tx);
    }
    if publication_blocks(&out) < before {
        Ok(out)
    } else {
        Ok(plan)
    }
}

#[derive(Default)]
pub struct PayloadSize {
    pub weight: usize,
    pub vbytes: usize,
    pub grouped: usize,
    pub forward: usize,
    pub reversed: usize,
}

/// Exact weight for the supplied proof with this plan and the replay
/// transaction shape. This is a local calculation. No keys or tables are needed.
pub fn payload_size(plan: &Plan, data: &[u8]) -> Result<PayloadSize> {
    let mut result = PayloadSize::default();
    let mut offset = 0;
    for tx in plan {
        let mut inputs = Vec::with_capacity(tx.len());
        for input in tx {
            let p = Profile::new(input.method)?;
            let mut witness = bitcoin::Witness::new();
            let mut reverse = false;
            for &slot in &input.slots {
                ensure!(slot.start == offset, "unexpected proof offset");
                let (parts, r) = template(&p, slot.read(data)?, slot.bits, input.mirror)?;
                reverse = r;
                for part in parts {
                    witness.push(part);
                }
                offset += slot.bits;
            }
            let ends = vec![vec![[0; 32]; p.n]; input.slots.len()];
            let options = leaves(&p, &ends, input.mirror)?;
            let (index, leaf) = options
                .iter()
                .enumerate()
                .find(|(_, l)| l.items == witness.len() && l.reverse == reverse)
                .ok_or_else(|| anyhow::anyhow!("missing funded leaf"))?;
            if p.method.compact() {
                if Some(leaf.items) == p.grouped_items() {
                    result.grouped += 1;
                } else if reverse {
                    result.reversed += 1;
                } else {
                    result.forward += 1;
                }
            }
            witness.push(&leaf.script);
            witness.push(vec![0; 65 + 32 * index]);
            let w = 4 * 41 + witness.size();
            ensure!(w <= input.weight, "payload exceeds signer budget");
            inputs.push(w);
        }
        let w = tx_weight(&inputs);
        result.weight += w;
        result.vbytes += w.div_ceil(4);
    }
    ensure!(
        offset == data.len().saturating_mul(8),
        "incomplete proof plan"
    );
    Ok(result)
}

pub struct Resources {
    pub slots: usize,
    pub chain_nodes: u128,
    pub bytes_per_copy: u128,
}

/// Count a distinct circuit only once, including for partially filled slots.
/// Multiple verifier copies share the chains but require separate tables.
pub fn resources(plan: &Plan) -> Result<Resources> {
    let mut counts = HashMap::new();
    for i in plan.iter().flatten() {
        for s in &i.slots {
            *counts.entry((i.method, s.bits)).or_insert(0usize) += 1;
        }
    }
    let mut r = Resources {
        slots: 0,
        chain_nodes: 0,
        bytes_per_copy: 0,
    };
    for ((method, width), count) in counts {
        let p = Profile::new(method)?;
        let bytes = match method {
            Method::Direct(k) => table_size(k, width)?,
            _ => Converter::public_bytes(&p, width)?,
        };
        r.slots += count;
        r.chain_nodes += (p.n * (p.last() + p.prefix() + 1)) as u128 * count as u128;
        r.bytes_per_copy += bytes as u128 * count as u128;
    }
    Ok(r)
}

static PRICES: LazyLock<HashMap<Method, (usize, Weights, Weights)>> = LazyLock::new(|| {
    let methods = [16, 25, 47, 70, 79, 101]
        .map(Method::Radix)
        .into_iter()
        .chain([8, 12, 16, 17, 19, 20].map(Method::Direct))
        .chain([
            Method::Mixed,
            Method::Variable,
            Method::Strict,
            Method::Compact,
            Method::CompactStrict,
        ]);
    methods
        .map(|m| {
            let p = Profile::new(m).unwrap();
            (m, (p.bits, Weights::new(&p, false), Weights::new(&p, true)))
        })
        .collect()
});
fn price(m: Method) -> Result<&'static (usize, Weights, Weights)> {
    PRICES
        .get(&m)
        .ok_or_else(|| anyhow::anyhow!("unsupported profile"))
}

fn mirror_slot(bits: usize) -> Method {
    [
        Method::Direct(8),
        Method::Radix(16),
        Method::Radix(25),
        Method::Radix(47),
        Method::Radix(70),
        Method::Radix(79),
        Method::Radix(101),
    ]
    .into_iter()
    .filter(|m| PRICES[m].0 >= bits)
    .min_by_key(|m| PRICES[m].2.input[1])
    .expect("one mirrored slot covers the requested bits")
}

// For each prefix, the smallest sufficient number of unused endpoints is
// also the cheapest. Never exceed the chain count, depth or verification
// work of the corresponding slot in the original mirrored plan.
fn short(bits: usize, full: Method, reference: Method) -> Result<(Method, usize)> {
    // The mirrored one-byte case has a direct dictionary with its own
    // translation security argument. Keep that construction for this cap.
    if matches!(reference, Method::Direct(_)) {
        return Ok((reference, PRICES[&reference].2.input[1]));
    }
    let cap = Profile::new(reference)?;
    let max_steps = cap.last();
    let max_hashes = cap.verification_hashes();
    let mut best = (full, PRICES[&full].2.input[1]);
    if bits <= cap.bits && PRICES[&reference].2.input[1] < best.1 {
        best = (reference, PRICES[&reference].2.input[1]);
    }
    if full.compact() && reference == Method::Radix(101) {
        let prior = if full.guard() {
            Method::Strict
        } else {
            Method::Variable
        };
        let (width, _, weights) = price(prior)?;
        if bits <= *width && weights.input[1] < best.1 {
            best = (prior, weights.input[1]);
        }
    }
    let mut ways = Big::from(1u8);
    let mut counts = [0usize; 100];
    let mut hashes = 0;
    for (i, d) in distances(max_steps, full.compact())
        .take(cap.n - 1)
        .enumerate()
    {
        let m = i + 1;
        hashes += d;
        if hashes > max_hashes {
            break;
        }
        counts[d - 1] += 1;
        ways = ways * m / counts[d - 1];
        let mut space = ways.clone();
        for r in 1..=cap.n - m {
            space = space * (m + r) / r;
            if space.bits() > bits as u64 {
                let method = if full.compact() {
                    Method::Tail {
                        opened: m,
                        omitted: r,
                        max_steps,
                        strict: full.guard(),
                    }
                } else {
                    Method::Short {
                        opened: m,
                        omitted: r,
                        max_steps,
                        strict: full.guard(),
                    }
                };
                let p = Profile::new(method)?;
                let cost = Weights::new(&p, false).input[1];
                if cost < best.1 {
                    best = (method, cost);
                }
                break;
            }
        }
    }
    Ok(best)
}
fn group_counts(count: usize, m: Method, ceiling: usize) -> Result<Vec<Vec<usize>>> {
    let w = &price(m)?.1.input;
    let mut left = count;
    let mut batches = vec![];
    while left > 0 {
        let mut g = vec![];
        let mut sum = 0;
        while left > 0 {
            let mut k = left.min(w.len() - 1);
            let overhead = 210 + 4 * crate::script::compact_len(g.len() + 1);
            while k > 0 && sum + w[k] + overhead > ceiling {
                k -= 1;
            }
            if k == 0 {
                break;
            }
            sum += w[k];
            left -= k;
            g.push(k);
        }
        ensure!(!g.is_empty(), "one slot exceeds transaction budget");
        batches.push(g);
    }
    Ok(batches)
}
fn batch(out: &mut Plan, at: &mut usize, bits: usize, m: Method, ceiling: usize) -> Result<()> {
    let (width, w, _) = price(m)?;
    let end = *at + bits;
    for group in group_counts(bits.div_ceil(*width), m, ceiling)? {
        let mut tx = vec![];
        for k in group {
            let slots = (0..k)
                .map(|_| {
                    let n = (*width).min(end - *at);
                    let s = Slot {
                        start: *at,
                        bits: n,
                    };
                    *at += n;
                    s
                })
                .collect();
            tx.push(Input {
                method: m,
                mirror: false,
                slots,
                weight: w.input[k],
            });
        }
        out.push(tx);
    }
    Ok(())
}
fn split_cost(bytes: usize, m: Method, ceiling: usize) -> Result<(usize, usize)> {
    let (bits, w, _) = price(m)?;
    let count = (8 * bytes).div_ceil(*bits);
    let gs = group_counts(count, m, ceiling)?;
    let weight = gs
        .iter()
        .map(|g| tx_weight(&g.iter().map(|&k| w.input[k]).collect::<Vec<_>>()))
        .sum();
    let storage = match m {
        Method::Direct(k) => {
            let tail = (8 * bytes) % bits;
            (count - usize::from(tail > 0)) * table_size(k, *bits)?
                + if tail > 0 { table_size(k, tail)? } else { 0 }
        }
        Method::Radix(25) => count * 1_289_376,
        Method::Radix(47) => count * 5_056_768,
        _ => 0,
    };
    Ok((weight, storage))
}
fn split(bytes: usize, direct: bool, ceiling: usize) -> Result<(usize, Method, Method)> {
    let (step, a, b) = if direct {
        (17, Method::Direct(17), Method::Direct(19))
    } else {
        (20, Method::Radix(25), Method::Radix(47))
    };
    let mut best = None;
    for x in (0..bytes).step_by(step).chain([bytes]) {
        let (wa, sa) = split_cost(x, a, ceiling)?;
        let (wb, sb) = split_cost(bytes - x, b, ceiling)?;
        let score = (sa + sb, wa + wb, x);
        if wa + wb <= BLOCK_BUDGET && best.is_none_or(|old| score < old) {
            best = Some(score);
        }
    }
    Ok((
        best.ok_or_else(|| anyhow::anyhow!("no split fits the block budget"))?
            .2,
        a,
        b,
    ))
}
pub fn plan(bytes: usize, layout: Layout, ceiling: usize) -> Result<Plan> {
    ensure!(
        bytes > 0 && bytes <= usize::MAX / 8,
        "expected a positive representable byte length"
    );
    let length = 8 * bytes;
    let mut at = 0;
    let mut out = vec![];
    match layout {
        Layout::Batch(m) => batch(&mut out, &mut at, length, m, ceiling)?,
        Layout::MixedDirect | Layout::Checkpoint => {
            let (x, a, b) = split(bytes, matches!(layout, Layout::MixedDirect), ceiling)?;
            batch(&mut out, &mut at, 8 * x, a, ceiling)?;
            batch(&mut out, &mut at, length - 8 * x, b, ceiling)?;
        }
        Layout::Mirror
        | Layout::Variable
        | Layout::Strict
        | Layout::Compact
        | Layout::CompactStrict => {
            let full = match layout {
                Layout::Variable => Method::Variable,
                Layout::Compact => Method::Compact,
                Layout::CompactStrict => Method::CompactStrict,
                Layout::Strict => Method::Strict,
                _ => Method::Radix(101),
            };
            let (capacity, _, weights) = price(full)?;
            let mut group = vec![];
            let mut sum = 0;
            while at < length {
                let remaining = length - at;
                let bits = remaining.min(*capacity);
                let (m, extra) = if remaining >= *capacity {
                    (full, weights.input[1])
                } else if full.variable() {
                    // The original slot at this ordinal starts earlier and
                    // thus has at least as many bits left in the stream.
                    let old = PRICES[&Method::Radix(101)].0;
                    let old_bits = (length - (at / capacity) * old).min(old);
                    short(bits, full, mirror_slot(old_bits))?
                } else {
                    let m = mirror_slot(remaining);
                    (m, price(m)?.2.input[1])
                };
                if sum + extra + 210 + 4 * crate::script::compact_len(group.len() + 1) > ceiling {
                    if group.is_empty() {
                        bail!("one slot exceeds transaction budget")
                    }
                    out.push(std::mem::take(&mut group));
                    sum = 0;
                }
                ensure!(214 + extra <= ceiling, "input exceeds transaction budget");
                group.push(Input {
                    method: m,
                    mirror: m.mirrored(),
                    slots: vec![Slot { start: at, bits }],
                    weight: extra,
                });
                at += bits;
                sum += extra;
            }
            out.push(group);
        }
    }
    // Tail costs and per-transaction rounding can favor a former layout on
    // small proofs. A guarded request only considers guarded alternatives.
    let alternative = match layout {
        Layout::Compact => Some(Layout::Variable),
        Layout::CompactStrict => Some(Layout::Strict),
        Layout::Strict => Some(Layout::Mirror),
        _ => None,
    };
    if let Some(alternative) = alternative
        && let Ok(previous) = plan(bytes, alternative, ceiling)
        && totals(&previous).2 < totals(&out).2
    {
        return Ok(previous);
    }
    Ok(out)
}
pub fn logical_value(raw: &Big, method: Method, width: usize) -> Result<Big> {
    if matches!(method, Method::Direct(_)) {
        Ok(raw % (Big::from(1u8) << width))
    } else {
        ensure!(
            raw.is_zero() || raw.bits() <= width as u64,
            "rank outside funded bit range"
        );
        Ok(raw.clone())
    }
}
