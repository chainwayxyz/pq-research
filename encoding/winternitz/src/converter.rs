//! One-shot, witness-sealed public-half rank decoder for dense placements.
use crate::{
    Key, Pair,
    circuit::{Circuit, Gate, Wire},
    codec::{Method, Opening, Profile, Signer},
    hash, random_key, shake,
    translate::{self, Pins},
    xkey, xor,
};
use anyhow::{Result, ensure};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::sync::{Arc, LazyLock};

// Only the public gate topology is shared. Each slot still gets new chains,
// wire labels, context, translation material and seal.
fn circuit(p: &Profile, width: usize) -> Arc<Circuit> {
    static FULL: LazyLock<Arc<Circuit>> = LazyLock::new(|| {
        let p = Profile::new(Method::Variable).unwrap();
        Arc::new(Circuit::build(&p, p.bits))
    });
    static COMPACT: LazyLock<Arc<Circuit>> = LazyLock::new(|| {
        let p = Profile::new(Method::Compact).unwrap();
        Arc::new(Circuit::build(&p, p.bits))
    });
    if p.method.compact() && width == p.bits {
        Arc::clone(&COMPACT)
    } else if p.method.variable() && width == p.bits {
        Arc::clone(&FULL)
    } else {
        Arc::new(Circuit::build(p, width))
    }
}
fn pad(prefix: &[u8], tag: &[u8], i: usize, label: &Key) -> Key {
    xkey(&[prefix, tag, &(i as u64).to_be_bytes(), label])
}
fn output(prefix: &[u8], i: usize, b: bool, k: &Key) -> Key {
    let mut v = pad(prefix, &[b'O', b as u8], i, k);
    v[31] = (v[31] & 254) | b as u8;
    v
}
fn label(values: &[Key], w: Wire, delta: Key) -> Key {
    let v = values[(w / 2) as usize];
    if w & 1 != 0 { xor(v, delta) } else { v }
}
fn color(values: &[bool], w: Wire) -> bool {
    values[(w / 2) as usize] ^ (w & 1 != 0)
}
fn crypt(header: &[u8], key: &Key, body: &mut [Key]) {
    let mut h = Shake256::default();
    h.update(header);
    h.update(b"P");
    h.update(key);
    let mut reader = h.finalize_xof();
    for row in body {
        let mut pad = [0; 32];
        reader.read(&mut pad);
        *row = xor(*row, pad);
    }
}
fn tag(header: &[u8], key: &Key, inputs: &[Key], mask: &Option<Key>, body: &[Key]) -> Key {
    let mut h = Shake256::default();
    for s in [header, &b"T"[..], &key[..]] {
        h.update(s)
    }
    for k in inputs.iter().chain(mask).chain(body) {
        h.update(k);
    }
    let mut result = [0; 32];
    h.finalize_xof().read(&mut result);
    result
}
fn parity(p: &Profile) -> Option<bool> {
    (p.method != Method::Mixed).then(|| {
        let nominal: usize = p
            .counts
            .iter()
            .enumerate()
            .map(|(d, c)| p.wire_digit(d).count_ones() as usize * c)
            .sum();
        // Each crossing subtracts one from the digit sum and flips exactly
        // one Gray bit. All assignments therefore have the same parity.
        let crossings = if p.method.variable() {
            crate::variable::code(p.method).extra
        } else {
            0
        };
        !(nominal + crossings).is_multiple_of(2)
    })
}
fn header(prefix: &[u8], n: usize, parity: Option<bool>) -> Vec<u8> {
    [
        prefix,
        b"/witness-seal/v1",
        &(n as u64).to_be_bytes(),
        &[parity.map_or(2, |b| b as u8)],
    ]
    .concat()
}
fn anchor(header: &[u8], p: bool, agg: Key) -> Key {
    xkey(&[header, b"K", &[p as u8], &agg])
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Converter {
    p: Profile,
    width: usize,
    ctx: Key,
    pins: Pins,
    table: Vec<Key>,
    adapters: Vec<Key>,
    mask: Option<Key>,
    tag: Key,
    body: Vec<Key>,
    pub locks: Vec<Pair>,
}
impl Converter {
    /// Price the public material from the gate and threshold networks.
    /// This creates no chains, keys, ciphertexts or output labels.
    pub fn public_bytes(p: &Profile, width: usize) -> Result<usize> {
        ensure!(
            width > 0 && width <= p.bits && !matches!(p.method, Method::Direct(_)),
            "invalid dense slot"
        );
        let c = circuit(p, width);
        let ands = c
            .gates
            .iter()
            .filter(|g| matches!(g, Gate::And(..)))
            .count();
        let pairs = p.n * (p.last() + 1) + c.outputs.len();
        let rows =
            translate::table_rows(p) + c.inputs + usize::from(parity(p).is_none()) + 1 + ands;
        Ok(64 * pairs + 32 * rows)
    }

    pub fn generate(s: &Signer, width: usize) -> Result<Self> {
        let p = &s.profile;
        ensure!(
            width > 0 && width <= p.bits && !matches!(p.method, Method::Direct(_)),
            "invalid dense slot"
        );
        let ctx = random_key();
        let seed = random_key();
        let prefix = [&b"Clementine/public-half/v1"[..], &ctx].concat();
        let mut index = 0u64;
        let mut source = || {
            let mut raw = [0; 64];
            shake(
                &[
                    b"Clementine/wire-label/v1",
                    &ctx,
                    &seed,
                    &index.to_be_bytes(),
                ],
                &mut raw,
            );
            index += 1;
            raw[63] = (raw[63] & 254) | ((raw[31] & 1) ^ 1);
            [raw[..32].try_into().unwrap(), raw[32..].try_into().unwrap()]
        };
        let pairs: Vec<Vec<Pair>> = (0..p.n)
            .map(|_| (0..p.width()).map(|_| source()).collect())
            .collect();
        let (pins, table) = translate::generate(&ctx, p, &s.chains, &pairs, &seed)?;
        let c = circuit(p, width);
        let mut delta = source()[0];
        delta[31] |= 1;
        let mut values = Vec::with_capacity(c.inputs + c.gates.len() + 1);
        values.push([0; 32]);
        let mut aggregate = [0; 32];
        let mut adapters = vec![];
        for (i, pair) in pairs.iter().flatten().enumerate() {
            let zero = pad(&prefix, b"I\0", i, &pair[0]);
            let one = pad(&prefix, b"I\x01", i, &pair[1]);
            aggregate = xor(aggregate, zero);
            adapters.push(xor(xor(one, zero), delta));
            values.push(zero);
        }
        let mut body = vec![];
        for (g, gate) in c.gates.iter().enumerate() {
            let v = match *gate {
                Gate::Xor(a, b) => xor(label(&values, a, delta), label(&values, b, delta)),
                Gate::And(a, b) => {
                    let right = label(&values, b, delta);
                    let zero = pad(&prefix, b"A", g, &right);
                    let one = pad(&prefix, b"A", g, &xor(right, delta));
                    body.push(xor(xor(zero, one), label(&values, a, delta)));
                    zero
                }
            };
            values.push(v);
        }
        let locks = c
            .outputs
            .iter()
            .enumerate()
            .map(|(i, &w)| {
                let zero = label(&values, w, delta);
                [
                    hash(&[&output(&prefix, i, false, &zero)]),
                    hash(&[&output(&prefix, i, true, &xor(zero, delta))]),
                ]
            })
            .collect();
        // Seal the gate body to the XOR of all active input keys. Only the
        // mixed-stage method needs a second possible parity.
        let parity = parity(p);
        let h = header(&prefix, c.inputs, parity);
        let bit = parity.unwrap_or(false);
        let key = anchor(
            &h,
            bit,
            if bit {
                xor(aggregate, delta)
            } else {
                aggregate
            },
        );
        let mask = parity
            .is_none()
            .then(|| xor(key, anchor(&h, true, xor(aggregate, delta))));
        crypt(&h, &key, &mut body);
        let tag = tag(&h, &key, &adapters, &mask, &body);
        Ok(Self {
            p: p.clone(),
            width,
            ctx,
            pins,
            table,
            adapters,
            mask,
            tag,
            body,
            locks,
        })
    }
    pub fn bytes(&self) -> usize {
        64 * self.pins.iter().map(Vec::len).sum::<usize>()
            + 32 * (self.table.len()
                + self.adapters.len()
                + usize::from(self.mask.is_some())
                + 1
                + self.body.len())
            + 64 * self.locks.len()
    }
    /// Returns selected labels in proof-bit order, most significant first.
    pub fn recover(&self, op: &Opening) -> Result<Vec<Key>> {
        ensure!(
            op.rank.bits() <= self.width as u64,
            "rank outside funded bit range"
        );
        ensure!(
            self.width > 0
                && self.width <= self.p.bits
                && self.locks.len() == self.width + 1
                && self.adapters.len() == self.p.n * self.p.width(),
            "wrong dense converter dimensions"
        );
        let active = translate::recover(&self.ctx, &self.p, &self.pins, &self.table, op)?;
        let prefix = [&b"Clementine/public-half/v1"[..], &self.ctx].concat();
        let c = circuit(&self.p, self.width);
        let mut values = vec![[0; 32]];
        let mut bits = vec![false];
        values.reserve(c.inputs + c.gates.len());
        bits.reserve(c.inputs + c.gates.len());
        let mut aggregate = [0; 32];
        let mut parity_bit = false;
        for (i, k) in active.iter().enumerate() {
            let digit = self.p.wire_digit(op.digits[i / self.p.width()]);
            let bit = (digit >> (i % self.p.width())) & 1 != 0;
            let mut v = pad(&prefix, &[b'I', bit as u8], i, k);
            if bit {
                v = xor(v, self.adapters[i]);
            }
            values.push(v);
            bits.push(bit);
            aggregate = xor(aggregate, v);
            parity_bit ^= bit;
        }
        let parity = parity(&self.p);
        ensure!(
            parity.is_none_or(|v| v == parity_bit),
            "wrong witness parity"
        );
        let h = header(&prefix, c.inputs, parity);
        let mut key = anchor(&h, parity_bit, aggregate);
        if parity_bit && let Some(mask) = self.mask {
            key = xor(key, mask);
        }
        ensure!(
            tag(&h, &key, &self.adapters, &self.mask, &self.body) == self.tag,
            "incorrect gate tape authentication"
        );
        let mut body = self.body.clone();
        crypt(&h, &key, &mut body);
        let mut rows = body.into_iter();
        for (g, gate) in c.gates.iter().enumerate() {
            let (v, bit) = match *gate {
                Gate::Xor(a, b) => (
                    xor(values[(a / 2) as usize], values[(b / 2) as usize]),
                    color(&bits, a) ^ color(&bits, b),
                ),
                Gate::And(a, b) => {
                    let adjust = rows
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("truncated AND tape"))?;
                    let y = color(&bits, b);
                    let pad = pad(&prefix, b"A", g, &values[(b / 2) as usize]);
                    (
                        if y {
                            xor(xor(pad, adjust), values[(a / 2) as usize])
                        } else {
                            pad
                        },
                        color(&bits, a) & y,
                    )
                }
            };
            values.push(v);
            bits.push(bit);
        }
        ensure!(rows.next().is_none(), "trailing AND rows");
        let mut out = vec![];
        for (i, &w) in c.outputs.iter().enumerate() {
            let bit = color(&bits, w);
            let k = output(&prefix, i, bit, &values[(w / 2) as usize]);
            ensure!(
                bit == (i == self.width || op.rank.bit(i as u64))
                    && hash(&[&k]) == self.locks[i][bit as usize],
                "incorrect decoded label or rank"
            );
            if i < self.width {
                out.push(k);
            }
        }
        out.reverse();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::open;
    use num_bigint::BigUint;

    #[test]
    #[ignore = "generates and authenticates two full compact converters"]
    fn independent_compact_copies_for_one_signature() -> Result<()> {
        let p = Profile::new(Method::CompactStrict)?;
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let mut first = Converter::generate(&signer, p.bits)?;
        let second = Converter::generate(&signer, p.bits)?;
        let value = BigUint::from_bytes_be(&vec![0xa6; p.bits / 8]);
        let (items, reverse) = signer.sign(value.clone(), p.bits, true)?;
        let opening = open(&p, &ends, &items, reverse)?;
        let a = first.recover(&opening)?;
        let b = second.recover(&opening)?;
        assert_eq!(a.len(), p.bits);
        assert_eq!(b.len(), p.bits);
        for i in 0..p.bits {
            let j = p.bits - 1 - i;
            let bit = usize::from(value.bit(j as u64));
            let ha = hash(&[&a[i]]);
            let hb = hash(&[&b[i]]);
            assert_eq!(ha, first.locks[j][bit]);
            assert_eq!(hb, second.locks[j][bit]);
            assert!(!first.locks[j].contains(&hb));
            assert!(!second.locks[j].contains(&ha));
        }

        first.body[0][0] ^= 1;
        let err = first.recover(&opening).unwrap_err();
        assert!(err.to_string().contains("gate tape authentication"));
        first.body[0][0] ^= 1;
        first.locks[p.bits][1][0] ^= 1;
        assert!(first.recover(&opening).is_err());
        first.locks[p.bits][1][0] ^= 1;
        assert_eq!(first.recover(&opening)?, a);
        let pin = first.pins[0].pop().unwrap();
        assert!(first.recover(&opening).is_err());
        first.pins[0].push(pin);
        let adapter = first.adapters.pop().unwrap();
        assert!(first.recover(&opening).is_err());
        first.adapters.push(adapter);
        first.locks.pop();
        assert!(first.recover(&opening).is_err());
        Ok(())
    }
}
