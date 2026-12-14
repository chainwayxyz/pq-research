//! Publish encrypted openings before spending a pre-funded Winternitz release.
//! The relay pays for data availability. Only the fixed release authorizes a
//! message. An evaluator authenticates the entire ciphertext before decoding.
use crate::{
    Key,
    codec::{Method, Opening, Profile, Signer, Witness, open},
    hash,
    plan::{Layout, Plan, STANDARD, Slot, plan, totals},
    random_key,
    script::{Weights, compact_len, leaf, tx_weight},
    shake,
};
use anyhow::{Context, Result, ensure};
use num_bigint::BigUint;
use sha2::{Digest, Sha512};

pub mod lookup;

const DOMAIN: &[u8] = b"pq-research/sealed/v4";
const HEADER: usize = 64;
// One standard single-input script-path spend. The maximum includes
// the control block, CompactSize fields, data pushes and transaction base.
pub const PAGE: usize = 397_285;

pub(crate) fn carrier_weight(bytes: usize) -> usize {
    let script = program_len(bytes);
    tx_weight(&[164 + 1 + compact_len(script) + script + 1 + 33])
}

pub(crate) fn program_len(bytes: usize) -> usize {
    let full = bytes / 520;
    let tail = bytes % 520;
    4 + full * 523
        + tail
        + match tail {
            0 => 0,
            1..=75 => 1,
            76..=255 => 2,
            _ => 3,
        }
}

pub(crate) fn openings(p: &Profile) -> usize {
    p.n - p.counts[p.last()]
}

fn nodes(p: &Profile) -> u128 {
    (p.n * (p.last() + p.prefix() + 1)) as u128
}

fn population(plan: &Plan) -> Result<u128> {
    plan.iter().flatten().try_fold(0, |sum, input| {
        Ok(sum + nodes(&Profile::new(input.method)?) * input.slots.len() as u128)
    })
}

pub enum Inner {
    Chains(Plan),
    /// Total number of proof bits, including the short final symbol.
    Direct(usize),
}

pub struct Budget {
    pub inner: Inner,
    pub nodes: u128,
    pub original_nodes: u128,
    pub packet: usize,
    pub parent_wu: usize,
    pub carriers: Vec<usize>, // weight of each single-page transaction
    pub release_wu: usize,
    pub(crate) release: Vec<Profile>,
}

/// A P2WSH spend is limited to 201 counted opcodes. Split the 512-bit
/// digest into eight independent 64-bit checks in the same transaction.
/// The first script also binds the setup and checks the pad key.
fn release_profiles(taproot: bool) -> Result<Vec<Profile>> {
    if taproot {
        let anchor = plan(HEADER, Layout::CompactStrict, STANDARD)?;
        ensure!(anchor.iter().flatten().count() == 1, "incomplete release");
        return Ok(vec![Profile::new(anchor[0][0].method)?]);
    }
    (0..8)
        .map(|i| {
            let (opened, omitted) = if i == 0 { (15, 12) } else { (16, 9) };
            Profile::new(Method::Tail {
                opened,
                omitted,
                max_steps: 15,
                strict: true,
            })
        })
        .collect()
}

fn release_price(profiles: &[Profile]) -> usize {
    let mut inputs = vec![];
    for (i, p) in profiles.iter().enumerate() {
        // Weights::new includes one 65-byte Taproot control block. A
        // P2WSH spend has the same base size and no control block.
        let control = usize::from(profiles.len() == 1);
        let items = p.witness_items() + 1 + control;
        let mut weight = Weights::new(p, false).input[1] - 66 * (1 - control);
        if i == 0 {
            // Manifest, checked hashlock, and its witness preimage.
            weight += 66 + 39 + 33 + compact_len(items + 1) - compact_len(items);
        }
        inputs.push(weight);
    }
    tx_weight(&inputs)
}

impl Budget {
    /// Use the original guarded planner if there is no gain, a second parent
    /// would be required, or the extra release key would increase exposure.
    pub fn candidate(bytes: usize) -> Result<Option<Self>> {
        Self::price(bytes, false, false)
    }

    pub fn direct(bytes: usize) -> Result<Option<Self>> {
        Self::price(bytes, true, false)
    }

    /// For comparison to the single-input benchmark. A Taproot key path
    /// can bypass the Script check. Use P2WSH for the hash-only release.
    pub fn taproot(bytes: usize, direct: bool) -> Result<Option<Self>> {
        Self::price(bytes, direct, true)
    }

    pub fn release_inputs(&self) -> usize {
        self.release.len()
    }

    fn price(bytes: usize, direct: bool, taproot: bool) -> Result<Option<Self>> {
        let baseline = plan(bytes, Layout::CompactStrict, STANDARD)?;
        let previous = totals(&baseline).2;
        let original = plan(bytes, Layout::Mirror, STANDARD)?;
        let original_nodes = population(&original)?;
        let release = release_profiles(taproot)?;
        ensure!(
            release
                .iter()
                .all(|p| p.method.guard() && p.bits == HEADER * 8 / release.len())
                && release
                    .iter()
                    .map(Profile::verification_hashes)
                    .sum::<usize>()
                    < 9790,
            "invalid release parameters"
        );
        // Include the pad key and its hash as a single one-step chain.
        let release_nodes = release.iter().map(nodes).sum::<u128>() + 2;
        let (inner, nodes, packet) = if direct {
            let bits = bytes * 8;
            let packet = bits
                .div_ceil(lookup::BITS)
                .checked_mul(32)
                .context("packet too large")?;
            // One copy, including every label lock and all possible
            // hidden row addresses for any given direct lookup query.
            if release_nodes + 2 * bits as u128 + (1 << lookup::BITS) > original_nodes {
                return Ok(None);
            }
            (Inner::Direct(bits), release_nodes, packet)
        } else {
            let nodes = population(&baseline)? + release_nodes;
            if nodes > original_nodes {
                return Ok(None);
            }
            let mut packet = 0usize;
            for i in baseline.iter().flatten() {
                let p = Profile::new(i.method)?;
                let add = 32 * openings(&p) * i.slots.len();
                packet = packet.checked_add(add).context("packet too large")?;
            }
            (Inner::Chains(baseline), nodes, packet)
        };
        let pages = packet.div_ceil(PAGE);
        // One existing fee coin, one 32-byte secret, a 35-byte P2WSH
        // hashlock and one 43-byte base output per data page.
        if pages > STANDARD / (4 * 43) {
            return Ok(None);
        }
        let parent_wu = 4 * (50 + compact_len(pages) + 43 * pages) + 2 + 1 + 33 + 36;
        if parent_wu > STANDARD {
            return Ok(None);
        }
        let carriers: Vec<_> = (0..packet)
            .step_by(PAGE)
            .map(|start| carrier_weight(PAGE.min(packet - start)))
            .collect();
        ensure!(
            carriers.iter().all(|&w| w <= STANDARD),
            "oversized data leaf"
        );
        let release_wu = release_price(&release);
        let result = Self {
            inner,
            nodes,
            original_nodes,
            packet,
            parent_wu,
            carriers,
            release_wu,
            release,
        };
        Ok((result.totals().2 < previous).then_some(result))
    }

    pub fn totals(&self) -> (usize, usize, usize) {
        let weights = [self.parent_wu, self.release_wu]
            .into_iter()
            .chain(self.carriers.iter().copied());
        weights.fold((0, 0, 0), |(n, wu, vb), w| {
            (n + 1, wu + w, vb + w.div_ceil(4))
        })
    }
}

pub(crate) type Root = [u8; 64];

pub(crate) struct PublicSlot {
    pub slot: Slot,
    pub profile: Profile,
    pub ends: Vec<Key>,
    pub tape: Option<Root>,
}

pub(crate) fn manifest(bytes: usize, slots: &[PublicSlot]) -> Result<Root> {
    let mut h = Sha512::new();
    h.update(DOMAIN);
    h.update(b"/manifest");
    h.update((bytes as u64).to_be_bytes());
    let mut cursor = 0usize;
    for s in slots {
        ensure!(
            s.slot.start == cursor
                && s.slot.bits > 0
                && s.slot.bits <= s.profile.bits
                && s.ends.len() == s.profile.n
                && s.profile.method.guard(),
            "inconsistent sealed slot"
        );
        cursor = cursor
            .checked_add(s.slot.bits)
            .context("invalid bit range")?;
        h.update((s.slot.start as u64).to_be_bytes());
        h.update((s.slot.bits as u64).to_be_bytes());
        let profile = bincode::serialize(&s.profile)?;
        h.update((profile.len() as u64).to_be_bytes());
        h.update(profile);
        h.update(s.ends.as_flattened());
        h.update([u8::from(s.tape.is_some())]);
        if let Some(commitment) = s.tape {
            h.update(commitment);
        }
    }
    ensure!(
        bytes.checked_mul(8) == Some(cursor),
        "incomplete sealed manifest"
    );
    Ok(h.finalize().into())
}

pub(crate) fn release_script(
    root: &Root,
    pin: &Key,
    profile: &Profile,
    ends: &[Key],
    first: bool,
) -> Result<Vec<u8>> {
    ensure!(
        profile.method.guard() && profile.bits >= 64,
        "invalid release profile"
    );
    if !first {
        return leaf(profile, &[ends.to_vec()]);
    }
    let mut script = vec![64];
    script.extend(root);
    script.push(0x75); // OP_DROP
    script.extend([0x82, 1, 32, 0x88, 0xa8, 32]); // SIZE 32 EQUALVERIFY SHA256
    script.extend(pin);
    script.push(0x88); // EQUALVERIFY
    script.extend(leaf(profile, &[ends.to_vec()])?);
    Ok(script)
}

// Every non-omitted coordinate is a full-width raw Winternitz node.
// Store only the nodes in physical chain order, without selectors.
fn write_slot(signer: Signer, slot: Slot, proof: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let p = &signer.profile;
    let (mask, digits) = p.encode(slot.read(proof)?)?;
    ensure!(mask == 0 && slot.bits <= p.bits, "unsupported sealed slot");
    for (i, d) in digits.into_iter().enumerate() {
        if d < p.last() {
            out.extend(signer.chains[i][d]);
        }
    }
    Ok(())
}

/// Recover both the chain index and the distance from the first endpoint
/// hit. Valid independent paths have unique hits except on a hash collision.
/// Unopened positions remain at their endpoint. The work counter also bounds
/// the cost of checking malformed packets.
pub(crate) fn read_slot(public: &PublicSlot, packet: &mut &[u8]) -> Result<Opening> {
    let p = &public.profile;
    let index: std::collections::HashMap<_, _> = public.ends.iter().copied().zip(0..).collect();
    ensure!(
        public.ends.len() == p.n && index.len() == p.n,
        "invalid sealed roster"
    );
    let mut digits = vec![p.last(); p.n];
    let mut suffix: Vec<_> = public.ends.iter().map(|&end| vec![end]).collect();
    let mut left = p.verification_hashes();
    let mut next = 0usize;
    for _ in 0..openings(p) {
        let (raw, remaining) = packet
            .split_first_chunk::<32>()
            .context("missing opening")?;
        *packet = remaining;
        let mut node = *raw;
        if p.prefix() != 0 {
            left = left.checked_sub(1).context("hash budget exhausted")?;
            node = hash(&[&node]);
        }
        let mut row = vec![node];
        let mut found = None;
        for distance in 1..=p.last().min(left) {
            node = hash(&[&node]);
            row.push(node);
            if let Some(&i) = index.get(&node) {
                found = Some((i, distance));
                break;
            }
        }
        let (i, distance) = found.context("unknown sealed opening")?;
        ensure!(i >= next, "duplicate or unordered sealed opening");
        next = i + 1;
        left -= distance;
        digits[i] -= distance;
        suffix[i] = row;
    }
    ensure!(left == 0, "incorrect sealed work sum");
    let rank = p.decode(0, &digits)?;
    ensure!(
        rank.bits() <= public.slot.bits as u64 && p.encode(rank.clone())?.1 == digits,
        "noncanonical sealed rank"
    );
    Ok(Opening {
        rank,
        digits,
        suffix,
    })
}

fn crypt(root: &Root, key: &Key, data: &[u8]) -> Vec<u8> {
    let mut stream = vec![0; data.len()];
    shake(&[DOMAIN, b"/pad", root, key], &mut stream);
    for (b, x) in stream.iter_mut().zip(data) {
        *b ^= x;
    }
    stream
}

fn message(root: &Root, key: &Key, parent: &Key, data: &[u8]) -> [u8; HEADER] {
    let mut h = Sha512::new();
    h.update(DOMAIN);
    h.update(b"/release");
    h.update(root);
    h.update(key);
    h.update(parent);
    h.update((data.len() as u64).to_be_bytes());
    h.update(data);
    h.finalize().into()
}

/// The pad key is fixed before funding. Only its SHA-256 pin is public.
pub(crate) struct PadKey(Key);

impl PadKey {
    pub fn new() -> Self {
        Self(random_key())
    }

    pub fn pin(&self) -> Key {
        hash(&[&self.0])
    }

    pub fn seal(self, root: &Root, proof: &[u8], signers: Vec<(Signer, Slot)>) -> Result<Pending> {
        let mut plain = Vec::new();
        for (s, slot) in signers {
            write_slot(s, slot, proof, &mut plain)?;
        }
        Ok(self.encrypt(root, &plain))
    }

    pub fn encrypt(self, root: &Root, plain: &[u8]) -> Pending {
        Pending {
            root: *root,
            key: self.0,
            ciphertext: crypt(root, &self.0, plain),
        }
    }
}

pub(crate) struct Pending {
    root: Root,
    key: Key,
    ciphertext: Vec<u8>,
}

impl Pending {
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Call only after fetching the complete ciphertext from confirmed spends.
    pub fn release(
        self,
        parent: &Key,
        confirmed: &[u8],
        signers: Vec<Signer>,
    ) -> Result<Vec<Witness>> {
        ensure!(
            confirmed == self.ciphertext,
            "unconfirmed or changed packet"
        );
        ensure!(matches!(signers.len(), 1 | 8), "wrong release key count");
        let msg = message(&self.root, &self.key, parent, confirmed);
        let width = HEADER / signers.len();
        let mut parts = vec![];
        for (signer, part) in signers.into_iter().zip(msg.chunks_exact(width)) {
            let (items, _) = signer.sign(BigUint::from_bytes_be(part), width * 8, false)?;
            parts.push(items);
        }
        parts[0].push(self.key.to_vec());
        Ok(parts)
    }
}

pub(crate) fn unseal(
    root: &Root,
    parent: &Key,
    confirmed: &[u8],
    pin: &Key,
    profiles: &[Profile],
    ends: &[Vec<Key>],
    parts: &[Witness],
) -> Result<Vec<u8>> {
    let count = profiles.len();
    ensure!(
        matches!(count, 1 | 8) && ends.len() == count && parts.len() == count,
        "incomplete release"
    );
    let (raw, first) = parts[0].split_last().context("missing pad key")?;
    let key: Key = raw.as_slice().try_into()?;
    ensure!(hash(&[&key]) == *pin, "wrong pad key");
    let expected = message(root, &key, parent, confirmed);
    let width = HEADER / count;
    for (i, part) in expected.chunks_exact(width).enumerate() {
        let witness = if i == 0 { first } else { &parts[i] };
        let op = open(&profiles[i], &ends[i], witness, false)?;
        ensure!(
            op.rank == BigUint::from_bytes_be(part),
            "invalid release commitment"
        );
    }
    Ok(crypt(root, &key, confirmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inner() -> Result<(PublicSlot, Signer)> {
        let profile = Profile::new(Method::CompactStrict)?;
        let signer = Signer::new(profile.clone());
        let slot = Slot {
            start: 0,
            bits: profile.bits,
        };
        Ok((
            PublicSlot {
                slot,
                profile,
                ends: signer.ends.clone(),
                tape: Some([0x01; 64]),
            },
            signer,
        ))
    }

    #[test]
    fn p2wsh_release_fits_each_witness_script_limit() -> Result<()> {
        use bitcoin::script::Instruction;
        let profiles = release_profiles(false)?;
        assert_eq!(profiles.len(), 8);
        for (i, profile) in profiles.iter().enumerate() {
            let bytes = release_script(
                &[1; 64],
                &[2; 32],
                profile,
                &vec![[3; 32]; profile.n],
                i == 0,
            )?;
            let script = bitcoin::Script::from_bytes(&bytes);
            assert_eq!(profile.bits, 64);
            assert!(script.len() <= 3600);
            assert!(profile.witness_items() + usize::from(i == 0) <= 100);
            let mut ops = 0;
            for op in script.instructions() {
                if let Instruction::Op(code) = op?
                    && code.to_u8() > 0x60
                {
                    ops += 1;
                }
            }
            assert_eq!(ops, if i == 0 { 197 } else { 200 });
        }
        assert_eq!(release_price(&profiles), 14_677);
        assert_eq!(profiles.iter().map(nodes).sum::<u128>(), 3232);
        Ok(())
    }

    #[test]
    fn setup_binds_the_roster_ranges_and_converter() -> Result<()> {
        let (mut s, _) = inner()?;
        let root = |s: &PublicSlot| manifest(268, std::slice::from_ref(s));
        let expected = root(&s)?;
        s.ends.swap(0, 1);
        assert_ne!(expected, root(&s)?);
        s.ends.swap(0, 1);
        s.tape = Some([2; 64]);
        assert_ne!(expected, root(&s)?);
        s.tape = None;
        assert_ne!(expected, root(&s)?);
        s.slot.start = 1;
        assert!(root(&s).is_err());
        s.slot.start = 0;
        s.slot.bits -= 1;
        assert!(root(&s).is_err());
        Ok(())
    }

    #[test]
    fn release_requires_exact_confirmed_data_and_valid_openings() -> Result<()> {
        let (s, signer) = inner()?;
        let data = (0..268).map(|i| i as u8).collect::<Vec<_>>();
        let root = manifest(data.len(), std::slice::from_ref(&s))?;
        let parent = [42; 32];
        let p = Budget::candidate(3216)?.unwrap().release;
        let receiver: Vec<_> = p.iter().cloned().map(Signer::new).collect();
        let ends: Vec<_> = receiver.iter().map(|s| s.ends.clone()).collect();
        let pad = PadKey::new();
        let pin = pad.pin();
        let pending = pad.seal(&root, &data, vec![(signer, s.slot)])?;
        let ciphertext = pending.ciphertext().to_vec();
        let items = pending.release(&parent, &ciphertext, receiver)?;
        let get = |r, id, ct: &[u8], w: &[Witness]| unseal(r, id, ct, &pin, &p, &ends, w);
        let mut plain = get(&root, &parent, &ciphertext, &items)?;
        let nodes = plain.as_slice();
        assert_eq!(nodes.len(), 32 * 308);
        let mut packet = nodes;
        let op = read_slot(&s, &mut packet)?;
        assert_eq!(op.rank, BigUint::from_bytes_be(&data));
        assert!(packet.is_empty());
        assert!(read_slot(&s, &mut &nodes[1..]).is_err());
        let mut reordered = nodes.to_vec();
        for i in 0..32 {
            reordered.swap(i, i + 32);
        }
        assert!(read_slot(&s, &mut reordered.as_slice()).is_err());
        *plain.last_mut().unwrap() ^= 1;
        assert!(read_slot(&s, &mut plain.as_slice()).is_err());
        assert!(get(&[0; 64], &parent, &ciphertext, &items).is_err());
        assert!(get(&root, &[43; 32], &ciphertext, &items).is_err());
        assert!(get(&root, &parent, &ciphertext[..ciphertext.len() - 1], &items).is_err());
        let mut changed = ciphertext.clone();
        changed[3] ^= 1;
        assert!(get(&root, &parent, &changed, &items).is_err());
        let mut wrong_key = items.clone();
        wrong_key[0].last_mut().unwrap()[0] ^= 1;
        assert!(get(&root, &parent, &ciphertext, &wrong_key).is_err());
        assert!(get(&root, &parent, &ciphertext, &items[..items.len() - 1]).is_err());
        let mut swapped = items.clone();
        swapped.swap(1, 2);
        assert!(get(&root, &parent, &ciphertext, &swapped).is_err());
        let mut damaged = items;
        damaged[0].iter_mut().find(|x| x.len() == 32).unwrap().pop();
        assert!(get(&root, &parent, &ciphertext, &damaged).is_err());

        let (s, signer) = inner()?;
        let pending = PadKey::new().seal(&root, &data, vec![(signer, s.slot)])?;
        let mut wrong = pending.ciphertext().to_vec();
        wrong[0] ^= 1;
        assert!(
            pending
                .release(&parent, &wrong, p.into_iter().map(Signer::new).collect())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn derive_digits_for_both_normalization_rules_and_reject_substitutions() -> Result<()> {
        for method in [Method::Strict, Method::CompactStrict, Method::Radix(101)] {
            let profile = Profile::new(method)?;
            for fill in [0, 0xff] {
                let s = Signer::new(profile.clone());
                let slot = Slot {
                    start: 0,
                    bits: profile.bits,
                };
                let data = vec![fill; slot.bits.div_ceil(8)];
                let mut public = PublicSlot {
                    slot,
                    profile: profile.clone(),
                    ends: s.ends.clone(),
                    tape: None,
                };
                let mut nodes = vec![];
                write_slot(s, slot, &data, &mut nodes)?;
                let op = read_slot(&public, &mut nodes.as_slice())?;
                let rank = slot.read(&data)?;
                assert_eq!(op.digits, profile.encode(rank.clone())?.1);
                assert_eq!(op.rank, rank);
                let mut duplicate = nodes.clone();
                duplicate.copy_within(0..32, 32);
                assert!(read_slot(&public, &mut duplicate.as_slice()).is_err());
                if fill == 0xff {
                    public.slot.bits -= 1;
                    assert!(read_slot(&public, &mut nodes.as_slice()).is_err());
                    public.slot = slot;
                }
                public.ends[0] = public.ends[1];
                assert!(read_slot(&public, &mut nodes.as_slice()).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn price_direct_dictionary_and_short_final_symbol() -> Result<()> {
        assert!(Budget::direct(1)?.is_none());
        for (n, wu, vb) in [
            (268, 15_776, 3_944),
            (3216, 74_190, 18_548),
            (65_104, 1_301_696, 325_424),
            (80_000, 1_596_733, 399_184),
            (81_920, 1_635_368, 408_842),
        ] {
            let b = Budget::direct(n)?.unwrap();
            let Inner::Direct(bits) = b.inner else {
                panic!("direct layout")
            };
            assert_eq!(bits, n * 8);
            assert_eq!(b.packet, 32 * bits.div_ceil(lookup::BITS));
            assert!(b.nodes + 2 * bits as u128 + (1 << lookup::BITS) <= b.original_nodes);
            assert_eq!(
                b.totals(),
                (b.packet.div_ceil(PAGE) + 2, wu + 5081, vb + 1271)
            );
            assert_eq!(
                Budget::taproot(n, true)?.unwrap().totals(),
                (b.packet.div_ceil(PAGE) + 2, wu, vb)
            );
            assert!(vb < 25 * n);
        }
        assert_eq!(lookup::public_bytes(640000, 1)?, 13_746_628_864);
        Ok(())
    }

    #[test]
    fn price_includes_all_publication_stages_and_chain_nodes() -> Result<()> {
        assert!(Budget::candidate(268)?.is_none());
        for n in [3217, 65104, 80000] {
            let b = Budget::candidate(n)?.unwrap();
            let (txs, wu, vb) = b.totals();
            assert!(vb < 25 * n);
            assert_eq!(txs, b.carriers.len() + 2);
            assert!(b.nodes <= b.original_nodes);
            let Inner::Chains(inner) = &b.inner else {
                panic!("expected Winternitz slots")
            };
            assert_eq!(
                b.nodes,
                population(inner)? + b.release.iter().map(nodes).sum::<u128>() + 2
            );
            assert_eq!(b.carriers.len(), b.packet.div_ceil(PAGE));
            let weights = b
                .carriers
                .iter()
                .copied()
                .chain([b.parent_wu, b.release_wu])
                .collect::<Vec<_>>();
            assert!(weights.iter().all(|&w| w <= STANDARD));
            assert_eq!(wu, weights.iter().sum::<usize>());
            assert_eq!(vb, weights.iter().map(|w| w.div_ceil(4)).sum::<usize>());
            if n == 80000 {
                assert_eq!((txs, wu, vb), (10, 2_979_442, 744_862));
                assert_eq!(
                    Budget::taproot(n, false)?.unwrap().totals(),
                    (10, 2_974_361, 743_591)
                );
            }
        }
        Ok(())
    }
}
