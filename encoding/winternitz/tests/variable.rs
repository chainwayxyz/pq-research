use anyhow::Result;
use bitcoin::Witness;
use num_bigint::BigUint as Big;
use rand::{RngCore, SeedableRng, rngs::StdRng};
use std::collections::HashSet;
use winternitz::{
    Key,
    circuit::{Circuit, Gate, Wire},
    codec::{Method, Profile, Signer, choose, hops, open, space},
    converter::Converter,
    hash,
    plan::{
        Layout, STANDARD, pack_blocks, payload_size, plan, publication_blocks, resources, totals,
    },
    script::{Weights, leaf, leaves, tx_weight},
};

// Simulate 64 independent placements at once. This compares the Boolean
// decoder with the integer codec without generating any secret labels.
fn check_rank_circuit(p: &Profile, width: usize) -> Result<()> {
    let c = Circuit::build(p, width);
    let mut values = vec![0u64; 1 + c.inputs];
    let mut expected = vec![0u64; width];
    let mut invalid = vec![];
    let limit = Big::from(1u8) << width;
    if p.method.variable() || limit < space(&p.counts) {
        // A genuine placement outside the funded proof range.
        invalid.push(p.encode(limit)?.1);
    }
    if p.method.variable() {
        // An unknown digit on one omitted chain and a wrong crossing sum.
        let mut excess = p.encode(Big::default())?.1;
        let omitted = excess.iter().position(|&d| d == p.last()).unwrap();
        excess[omitted] += 1;
        assert!(p.decode(0, &excess).is_err());
        invalid.extend([excess, vec![0; p.n]]);
    }
    if p.method.compact() {
        // Move three distance-one openings 48 places. The total work,
        // per-boundary limits and histogram still match, but a prefix
        // lies outside the 32-entry window of retained suffix sums.
        let mut counts = p.counts.clone();
        counts[99] -= 3;
        counts[51] += 3;
        let digits: Vec<_> = counts
            .iter()
            .enumerate()
            .flat_map(|(d, &n)| std::iter::repeat_n(d, n))
            .collect();
        assert_eq!(digits.iter().map(|&d| 100 - d).sum::<usize>(), 9440);
        assert!(p.decode(0, &digits).is_err());
        invalid.push(digits);
    }
    let valid = u64::MAX >> invalid.len();
    let lanes = 64 - invalid.len();
    let mut put = |j: usize, digits: &[usize]| {
        for (wire, x) in values[1..].iter_mut().enumerate() {
            let digit = p.wire_digit(digits[wire / p.width()]);
            *x |= (((digit >> (wire % p.width())) & 1) as u64) << j;
        }
    };
    for (j, rank) in ranks(width, lanes - 2).enumerate() {
        let (mask, digits) = p.encode(rank.clone())?;
        assert_eq!(p.decode(mask, &digits)?, rank);
        put(j, &digits);
        for (i, v) in expected.iter_mut().enumerate() {
            *v |= u64::from(rank.bit(i as u64)) << j;
        }
    }
    for (j, digits) in invalid.iter().enumerate() {
        put(lanes + j, digits);
    }
    let read = |values: &[u64], w: Wire| {
        let v = values[(w / 2) as usize];
        if w & 1 == 0 { v } else { !v }
    };
    values.reserve(c.gates.len());
    for &g in &c.gates {
        values.push(match g {
            Gate::Xor(a, b) => read(&values, a) ^ read(&values, b),
            Gate::And(a, b) => read(&values, a) & read(&values, b),
        });
    }
    assert_eq!(read(&values, c.outputs[width]), valid);
    for (i, &bit) in expected.iter().enumerate() {
        assert_eq!(read(&values, c.outputs[i]) & valid, bit, "rank bit {i}");
    }
    Ok(())
}

#[test]
fn variable_rank_circuit() -> Result<()> {
    let p = Profile::new(Method::Variable)?;
    check_rank_circuit(&p, p.bits)?;
    let p = Profile::new(Method::Compact)?;
    check_rank_circuit(&p, p.bits)?;
    check_rank_circuit(&p, p.bits - 13)
}

#[test]
#[ignore = "builds the dense rank circuits for both layouts at every final width"]
fn every_dense_final_circuit() -> Result<()> {
    let mut seen = HashSet::new();
    for bytes in (1..=536).chain((268 * 16 + 1)..=268 * 17) {
        for layout in [
            Layout::Variable,
            Layout::Strict,
            Layout::Compact,
            Layout::CompactStrict,
        ] {
            let groups = plan(bytes, layout, STANDARD)?;
            let input = groups.iter().flatten().last().unwrap();
            let width = input.slots[0].bits;
            let p = Profile::new(input.method)?;
            if !matches!(p.method, Method::Direct(_))
                && seen.insert((p.method.variable(), p.prefix(), p.counts.clone(), width))
            {
                check_rank_circuit(&p, width)?;
            }
        }
    }
    Ok(())
}

fn ranks(width: usize, n: usize) -> impl Iterator<Item = Big> {
    let mut rng = StdRng::seed_from_u64(101);
    let limit = Big::from(1u8) << width;
    [Big::default(), &limit - 1u8]
        .into_iter()
        .chain((0..n).map(move |_| {
            let mut bytes = vec![0; width.div_ceil(8)];
            rng.fill_bytes(&mut bytes);
            Big::from_bytes_le(&bytes) % &limit
        }))
}

#[test]
fn placement_capacity_with_the_same_chain_budget() -> Result<()> {
    // Inclusion-exclusion on bounded compositions counts every placement,
    // even those not expressible by the funded script.
    for (method, minimum, bits) in [
        (Method::Variable, 1, 2205),
        (Method::Variable, 2, 2192),
        (Method::Compact, 1, 2192),
    ] {
        let p = Profile::new(method)?;
        let m = p.n - p.counts[p.last()];
        let total = p.verification_hashes() - minimum * m;
        let radix = p.last() + p.prefix() + 1 - minimum;
        let mut sums = [Big::default(), Big::default()];
        for j in 0..=total / radix {
            sums[j % 2] += choose(m, j) * choose(total - j * radix + m - 1, m - 1);
        }
        let placements = choose(p.n, m) * (&sums[0] - &sums[1]);
        assert_eq!(placements.bits() - 1, bits);
        assert!(p.bits as u64 <= bits);
    }
    Ok(())
}

#[test]
fn variable_ranks_have_the_original_chain_budget() -> Result<()> {
    let p = Profile::new(Method::Variable)?;
    let old = Profile::new(Method::Radix(101))?;
    assert_eq!(
        (p.bits, p.n, p.last() + p.prefix()),
        (2124, old.n, old.last())
    );
    let steps: usize = old
        .counts
        .iter()
        .enumerate()
        .map(|(d, &c)| (old.last() - d) * c)
        .sum();
    assert_eq!(steps, 9790);
    for rank in ranks(p.bits, 1024) {
        let (mask, digits) = p.encode(rank.clone())?;
        assert_eq!(p.decode(mask, &digits)?, rank);
        let parity = digits
            .iter()
            .fold(0, |acc, &d| acc ^ p.wire_digit(d).count_ones());
        assert_eq!(parity & 1, 0);
        assert_eq!(digits.iter().filter(|&&d| d < p.last()).count(), 308);
        assert_eq!(
            digits
                .iter()
                .filter(|&&d| d < p.last())
                .map(|&d| old.last() - d)
                .sum::<usize>(),
            steps
        );
    }
    assert!(p.encode(Big::from(1u8) << (p.bits + 1)).is_err());
    assert!(p.decode(0, &vec![p.last(); p.n]).is_err());
    Ok(())
}

// Ask rust-bitcoin to size the complete witness, including CompactSize
// lengths. Include the stripped input and the control path for the
// leaf the signer selected from the complete funded tree.
fn input_weight(p: &Profile, ends: &[Key], w: &[Vec<u8>], reverse: bool) -> Result<usize> {
    let options = leaves(p, &[ends.to_vec()], p.method.mirrored())?;
    let (index, chosen) = options
        .iter()
        .enumerate()
        .find(|(_, l)| l.reverse == reverse && l.items == w.len())
        .unwrap();
    let mut wire = Witness::from_slice(w);
    wire.push(&chosen.script);
    wire.push(vec![0; 65 + 32 * index]);
    Ok(4 * 41 + wire.size())
}

#[test]
fn variable_reference_vectors() -> Result<()> {
    // Independent integer calculation using Python math.comb. Hash the
    // logical digits, each encoded as one byte in forward roster order.
    let p = Profile::new(Method::Variable)?;
    let counter: Vec<_> = (0..266).map(|x| x as u8).collect();
    let cases = [
        (
            Big::default(),
            "9dd1d9d4a46f35ec823e87e53d66b80a1614dcf000408f0a2ed89d4e58dd2059",
            30902,
        ),
        (
            Big::from(1u8),
            "34925dc4c5f41ea93ecd214c501c5cfb16c7c968bfe36057117d0ec470a0c8f4",
            30903,
        ),
        (
            (Big::from(1u8) << p.bits) - 1u8,
            "22f7c18ba87780bd50be4a34983eafb63507753541c8f0b9583fd2e8aa0cc445",
            31233,
        ),
        (
            Big::from_bytes_be(&counter) >> 4,
            "ea42eda62972ea583f437e80bb35e9df6e278f48438eab95b8c190d118cd6684",
            31222,
        ),
    ];
    for (rank, digest, weight) in cases {
        let digits: Vec<_> = p
            .encode(rank.clone())?
            .1
            .into_iter()
            .map(|d| d as u8)
            .collect();
        assert_eq!(hex::encode(hash(&[&digits])), digest);
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let (w, rev) = signer.sign(rank, p.bits, true)?;
        assert!(!rev);
        assert_eq!(input_weight(&p, &ends, &w, rev)?, weight);
    }
    Ok(())
}

#[test]
fn variable_presentations_fit_the_serialized_budget() -> Result<()> {
    let p = Profile::new(Method::Variable)?;
    let budget = Weights::new(&p, true).input[1];
    assert_eq!(budget, 31371);
    assert_eq!(p.witness_items(), 689);
    let mut orientations = [false; 2];
    let mut late = p.encode(Big::default())?.1;
    late.rotate_left(230);
    let high = p.decode(0, &late)?;
    for rank in ranks(p.bits, 32).chain([high]) {
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let (w, reverse) = signer.sign(rank.clone(), p.bits, true)?;
        orientations[reverse as usize] = true;
        assert!(input_weight(&p, &ends, &w, reverse)? <= budget);
        assert_eq!(open(&p, &ends, &w, reverse)?.rank, rank);
        assert!(open(&p, &ends, &w, !reverse).is_err());
        for pos in [0, 98, 196, w.len() - 2, w.len() - 1] {
            let mut damaged = w.clone();
            damaged[pos] = vec![0xff; 31];
            assert!(open(&p, &ends, &damaged, reverse).is_err());
        }
    }
    assert_eq!(orientations, [true, true]);
    Ok(())
}

#[test]
fn strict_uses_the_same_shifts_with_explicit_raw_width_checks() -> Result<()> {
    let p = Profile::new(Method::Strict)?;
    let base = Profile::new(Method::Variable)?;
    let signer = Signer::new(p.clone());
    let ends = signer.ends.clone();
    let rosters = std::slice::from_ref(&ends);
    let strict = leaf(&p, rosters)?;
    let normalized = leaf(&base, rosters)?;
    assert_eq!((strict.len(), normalized.len()), (21236, 20004));
    assert_eq!(strict.len() - normalized.len(), 4 * 308);
    assert_eq!(Weights::new(&p, true).input[1], 32603);
    let value = (Big::from(1u8) << p.bits) - 1u8;
    let (mut w, rev) = signer.sign(value.clone(), p.bits, true)?;
    for profile in [&p, &base] {
        assert_eq!(open(profile, &ends, &w, rev)?.rank, value);
    }
    w[98].pop();
    assert!(open(&p, &ends, &w, rev).is_err());
    assert_eq!(
        totals(&plan(3186, Layout::Strict, STANDARD)?),
        (1, 391450, 97863)
    );
    assert_eq!(
        totals(&plan(80000, Layout::Strict, STANDARD)?),
        (26, 9830936, 2457747)
    );
    for bytes in [1, 44, 76, 121, 252, 253] {
        assert_eq!(
            totals(&plan(bytes, Layout::Strict, STANDARD)?),
            totals(&plan(bytes, Layout::Mirror, STANDARD)?)
        );
    }
    Ok(())
}

#[test]
fn raw_width_rule_is_distinct_from_endpoint_authentication() -> Result<()> {
    // Construct endpoints deliberately using preimages of different lengths.
    // A length guard must reject even when all the hash comparisons succeed.
    let profile = |strict| {
        Profile::new(Method::Short {
            opened: 1,
            omitted: 1,
            max_steps: 2,
            strict,
        })
    };
    let p = profile(false)?;
    for len in [0, 1, 31, 32, 33, 520, 521] {
        let raw = vec![42u8; len];
        let node = hash(&[&raw]);
        let ends = [hops(node, p.last()), [88; 32]];
        let witness = [vec![], raw];
        let op = open(&p, &ends, &witness, false);
        assert_eq!(op.is_ok(), len <= 520);
        if let Ok(op) = op {
            assert_eq!(op.suffix[0][0], node);
        }
        assert_eq!(
            open(&profile(true)?, &ends, &witness, false).is_ok(),
            len == 32
        );
    }
    Ok(())
}

#[test]
fn public_material_includes_the_exact_tail() -> Result<()> {
    for (layout, slots, nodes, bytes) in [
        (Layout::Compact, 299, 11_515_256, 17_894_078_496),
        (Layout::CompactStrict, 299, 11_515_256, 17_894_078_496),
        (Layout::Variable, 302, 11_622_830, 21_243_578_336),
        (Layout::Strict, 302, 11_622_830, 21_243_578_336),
        (Layout::Mirror, 318, 12_245_662, 31_502_961_760),
        (Layout::MixedDirect, 6_225, 466_480, 141_622_449_664),
    ] {
        let n = if matches!(layout, Layout::MixedDirect) {
            13995
        } else {
            80000
        };
        let r = resources(&plan(n, layout, STANDARD)?)?;
        assert_eq!(
            (r.slots, r.chain_nodes, r.bytes_per_copy),
            (slots, nodes, bytes)
        );
    }
    Ok(())
}

#[test]
fn variable_signer_budgets_and_ranges() -> Result<()> {
    for (n, txs, wu, vb) in [
        (1, 1, 835, 209),
        (531, 1, 62956, 15739),
        (3186, 1, 376666, 94167),
        (3187, 1, 377273, 94319),
        (3452, 2, 408739, 102186),
        (19008, 6, 2248628, 562160),
        (31544, 10, 3730569, 932647),
        (63131, 20, 7464996, 1866259),
        (65104, 21, 7698408, 1924612),
        (79219, 25, 9367155, 2341801),
        (80000, 26, 9459632, 2364921),
        (81920, 26, 9686495, 2421637),
    ] {
        let groups = plan(n, Layout::Variable, STANDARD)?;
        assert_eq!(totals(&groups), (txs, wu, vb));
        assert!(vb <= totals(&plan(n, Layout::Mirror, STANDARD)?).2);
        let mut at = 0;
        for g in groups {
            assert!(tx_weight(&g.iter().map(|i| i.weight).collect::<Vec<_>>()) <= STANDARD);
            for input in g {
                assert_eq!(input.slots.len(), 1);
                let s = input.slots[0];
                assert_eq!(s.start, at);
                assert_eq!(s.bits, (n * 8 - at).min(2124));
                assert!(s.bits <= Profile::new(input.method)?.bits);
                at += s.bits;
            }
        }
        assert_eq!(at, n * 8);
    }
    assert!(plan(0, Layout::Variable, STANDARD).is_err());
    assert!(plan(531, Layout::Variable, 31371 + 213).is_err());
    Ok(())
}

#[test]
fn authenticated_variable_and_partial_slots() -> Result<()> {
    for (layout, bytes, expected) in [
        (Layout::Variable, 531, 70_525_408),
        (Layout::Variable, 266, 0),
        (Layout::Variable, 80000, 15_430_528),
        (Layout::Compact, 268, 59_939_968),
        (Layout::CompactStrict, 80000, 31_968_032),
    ] {
        let groups = plan(bytes, layout, STANDARD)?;
        let input = groups.iter().flatten().last().unwrap();
        let p = Profile::new(input.method)?;
        let width = input.slots[0].bits;
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let mut converter = Converter::generate(&signer, width)?;
        assert_eq!(Converter::public_bytes(&p, width)?, converter.bytes());
        if expected != 0 {
            assert_eq!(converter.bytes(), expected);
        }
        let rank = (Big::from(1u8) << width) - 1u8;
        let (w, rev) = signer.sign(rank.clone(), width, input.mirror)?;
        let mut op = open(&p, &ends, &w, rev)?;
        assert_eq!(op.rank, rank);
        let labels = converter.recover(&op)?;
        assert_eq!(labels.len(), width);
        for (i, key) in labels.iter().rev().enumerate() {
            assert_eq!(hash(&[key]), converter.locks[i][1]);
            assert_ne!(hash(&[key]), converter.locks[i][0]);
        }
        if p.method.compact() {
            // A 1-step opening still needs its own authenticated node.
            let i = op.digits.iter().position(|&d| d == 99).unwrap();
            op.suffix[i][0][0] ^= 1;
            assert!(converter.recover(&op).is_err());
            op.suffix[i][0][0] ^= 1;
            op.rank += 1u8;
            assert!(converter.recover(&op).is_err());
            op.rank -= 1u8;
            converter.locks[0][1][0] ^= 1;
            assert!(converter.recover(&op).is_err());
            converter.locks[0][1][0] ^= 1;
        }
        op.suffix[0][0][0] ^= 1;
        assert!(converter.recover(&op).is_err());
        op.suffix[0][0][0] ^= 1;
        op.suffix[0].pop();
        assert!(converter.recover(&op).is_err());
    }
    Ok(())
}

#[test]
#[ignore = "sweeps all byte-stream residues modulo 2124 bits"]
fn every_final_slot_width() -> Result<()> {
    let mut seen = [false; 531];
    for bytes in 1..=531 {
        let groups = plan(bytes, Layout::Variable, STANDARD)?;
        let baseline = plan(bytes, Layout::Mirror, STANDARD)?;
        let strict = plan(bytes, Layout::Strict, STANDARD)?;
        for current in [&groups, &strict] {
            assert!(totals(current).2 <= totals(&baseline).2);
            let mut old = baseline.iter().flatten();
            for i in current.iter().flatten() {
                let a = Profile::new(i.method)?;
                let b = Profile::new(old.next().unwrap().method)?;
                assert!(a.n <= b.n);
                assert!(a.last() + a.prefix() <= b.last());
                assert!(a.verification_hashes() <= b.verification_hashes());
            }
        }
        let input = groups.iter().flatten().last().unwrap();
        let p = Profile::new(input.method)?;
        let width = input.slots[0].bits;
        seen[width / 4 - 1] = true;
        assert!(width <= p.bits);
        assert!(p.n <= 382 && p.last() + p.prefix() <= 100);
        if matches!(p.method, Method::Short { .. }) {
            assert!(space(&p.counts).bits() > width as u64);
        }
        let rank = (Big::from(1u8) << width) - 1u8;
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let (w, reverse) = signer.sign(rank.clone(), width, input.mirror)?;
        assert_eq!(open(&p, &ends, &w, reverse)?.rank, rank);
        assert!(input_weight(&p, &ends, &w, reverse)? <= input.weight);
    }
    assert!(seen.into_iter().all(|used| used));
    Ok(())
}

#[test]
fn compact_reference_vectors() -> Result<()> {
    // Independent bucket and selector calculation using Python math.comb.
    let p = Profile::new(Method::Compact)?;
    let counter: Vec<u8> = (0..268).map(|i| i as u8).collect();
    for (v, expected, wu) in [
        (
            Big::default(),
            "d27d7cf6abdea224211b6e7965f177ca4abe40a1bde4221425eddce13c9c8725",
            30741,
        ),
        (
            Big::from(1u8),
            "97b70c0d91d6828e984b9dcb824b70b10af025dad55b7ed53b620ba0b860ab6b",
            30742,
        ),
        (
            (Big::from(1u8) << p.bits) - 1u8,
            "3af12574cd09f780a0234ebf299112d0a4efee16260f5d01abf1805ff7e6e09e",
            31272,
        ),
        (
            Big::from_bytes_be(&counter),
            "bbffa779fb994d02c39d6cf7dca38b8390ac5d5b66676bff7b49384ef84f7b78",
            31012,
        ),
    ] {
        let digits: Vec<_> = p
            .encode(v.clone())?
            .1
            .into_iter()
            .map(|x| x as u8)
            .collect();
        assert_eq!(hex::encode(hash(&[&digits])), expected);
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let (w, reverse) = signer.sign(v.clone(), p.bits, true)?;
        assert_eq!(input_weight(&p, &ends, &w, reverse)?, wu);
        assert_eq!(open(&p, &ends, &w, reverse)?.rank, v);
    }
    Ok(())
}

#[test]
fn compact_roster_and_shift_schedule() -> Result<()> {
    let p = Profile::new(Method::Compact)?;
    let strict = Profile::new(Method::CompactStrict)?;
    assert_eq!((p.bits, p.n, p.last(), p.prefix()), (2144, 382, 100, 0));
    assert_eq!((p.verification_hashes(), p.witness_items()), (9440, 718));
    assert_eq!(p.counts, strict.counts);
    for v in ranks(p.bits, 1024) {
        let (_, digits) = p.encode(v.clone())?;
        assert_eq!(p.decode(0, &digits)?, v);
        assert_eq!(digits.iter().filter(|&&d| d < 100).count(), 308);
        assert_eq!(digits.iter().map(|&d| 100 - d).sum::<usize>(), 9440);
    }
    // This histogram needs the universal schedule. Arrange it so
    // reverse selectors save more than the extra control-block level.
    let mut late = p.encode(Big::from(223u8) << 2120usize)?.1;
    late.sort_unstable_by(|a, b| b.cmp(a));
    late.rotate_left(1);
    let mut choices = HashSet::new();
    for v in ranks(p.bits, 64).chain([p.decode(0, &late)?]) {
        let signer = Signer::new(p.clone());
        let ends = signer.ends.clone();
        let (w, reverse) = signer.sign(v.clone(), p.bits, true)?;
        choices.insert((w.len(), reverse));
        for (profile, size, weight) in [(&p, 19989, 31446), (&strict, 21221, 32678)] {
            let op = open(profile, &ends, &w, reverse)?;
            assert_eq!(op.rank, v);
            let funded = leaves(profile, std::slice::from_ref(&ends), true)?;
            let shape: Vec<_> = funded
                .iter()
                .map(|l| (l.script.len(), l.items, l.reverse))
                .collect();
            assert_eq!(
                shape,
                [
                    (size - 174, 665, false),
                    (size, 718, false),
                    (size, 718, true)
                ]
            );
            assert_eq!(Weights::new(profile, true).input[1], weight);
            assert!(input_weight(profile, &ends, &w, reverse)? <= weight);
            assert!(open(profile, &ends, &w, !reverse).is_err());
            let fixed = w.len() - 188 * 2;
            for i in [0, 119, 120, 239, 240, fixed - 1, fixed, w.len() - 1] {
                let mut bad = w.clone();
                bad[i] = vec![0xff; 31];
                assert!(open(profile, &ends, &bad, reverse).is_err());
            }
            let mut out_of_pool = w.clone();
            out_of_pool[240] = vec![120];
            assert!(open(profile, &ends, &out_of_pool, reverse).is_err());
        }
    }
    assert_eq!(
        choices,
        HashSet::from([(665, false), (718, false), (718, true)])
    );
    Ok(())
}

#[test]
fn compact_publication_budgets_and_block_boundaries() -> Result<()> {
    for (layout, n, tx, wu, vb) in [
        (Layout::Compact, 3216, 1, 377566, 94392),
        (Layout::CompactStrict, 3216, 1, 392350, 98088),
        (Layout::Compact, 65104, 21, 7644705, 1911187),
        (Layout::CompactStrict, 65104, 21, 7944065, 1986027),
        (Layout::Compact, 80000, 25, 9393662, 2348428),
        (Layout::CompactStrict, 80000, 25, 9761506, 2440389),
    ] {
        let plain = plan(n, layout, STANDARD)?;
        assert_eq!(totals(&plain), (tx, wu, vb));
        let packed = pack_blocks(plain.clone())?;
        if matches!(layout, Layout::CompactStrict) && n == 65104 {
            assert_eq!(
                (publication_blocks(&plain), publication_blocks(&packed)),
                (3, 2)
            );
            assert_eq!(totals(&packed), (22, 7944279, 1986081));
        } else {
            assert_eq!(totals(&packed), totals(&plain));
        }
        let mut at = 0;
        let mut compare = plain.iter().flatten();
        for group in packed {
            assert!(tx_weight(&group.iter().map(|i| i.weight).collect::<Vec<_>>()) <= STANDARD);
            for input in group {
                let prev = compare.next().unwrap();
                assert_eq!((input.method, input.weight), (prev.method, prev.weight));
                for slot in input.slots {
                    assert_eq!((slot.start, slot.bits), (at, (8 * n - at).min(2144)));
                    at += slot.bits;
                }
            }
        }
        assert!(compare.next().is_none());
        assert_eq!(at, 8 * n);
    }
    Ok(())
}

#[test]
#[ignore = "checks every byte-sized remainder with small and full mirrored reference slots"]
fn compact_tail_bounds_and_fallbacks() -> Result<()> {
    for offset in [0, 268, 268 * 16, 268 * 298] {
        for n in offset + 1..=offset + 268 {
            let mirror = plan(n, Layout::Mirror, STANDARD)?;
            for (current, prior, guard) in [
                (Layout::Compact, Layout::Variable, false),
                (Layout::CompactStrict, Layout::Strict, true),
            ] {
                let groups = plan(n, current, STANDARD)?;
                assert!(totals(&groups).2 <= totals(&plan(n, prior, STANDARD)?).2);
                assert!(totals(&groups).2 <= totals(&mirror).2);
                let mut reference = mirror.iter().flatten();
                let mut at = 0;
                for tx in &groups {
                    assert!(
                        tx_weight(&tx.iter().map(|i| i.weight).collect::<Vec<_>>()) <= STANDARD
                    );
                    for i in tx {
                        let old = Profile::new(reference.next().unwrap().method)?;
                        let p = Profile::new(i.method)?;
                        assert!(p.n <= old.n && p.last() + p.prefix() <= old.last());
                        assert!(p.verification_hashes() <= old.verification_hashes());
                        if guard {
                            assert!(!matches!(
                                p.method,
                                Method::Compact
                                    | Method::Variable
                                    | Method::Short { strict: false, .. }
                                    | Method::Tail { strict: false, .. }
                            ));
                        }
                        assert_eq!(i.slots.len(), 1);
                        let slot = i.slots[0];
                        assert_eq!(slot.start, at);
                        assert!(slot.bits > 0 && slot.bits <= p.bits);
                        at += slot.bits;
                    }
                }
                assert_eq!(at, n * 8);
                // Exercise the complete signing and opening path on the
                // last input, including true short, full and legacy slots.
                let input = groups.iter().flatten().last().unwrap();
                let p = Profile::new(input.method)?;
                let width = input.slots[0].bits;
                let v = (Big::from(1u8) << width) - 1u8;
                let signer = Signer::new(p.clone());
                let ends = signer.ends.clone();
                let (w, reverse) = signer.sign(v.clone(), width, input.mirror)?;
                assert_eq!(open(&p, &ends, &w, reverse)?.rank, v);
                assert!(input_weight(&p, &ends, &w, reverse)? <= input.weight);
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "serialize both 80,000-byte counter publications without starting a node"]
fn compact_counter_transactions() -> Result<()> {
    let proof: Vec<_> = (0..80000).map(|i| i as u8).collect();
    for (layout, wu, vb) in [
        (Layout::Compact, 9_268_941, 2_317_244),
        (Layout::CompactStrict, 9_636_785, 2_409_205),
    ] {
        let groups = plan(proof.len(), layout, STANDARD)?;
        let mut weights = vec![];
        let mut grouped = 0;
        for tx in groups {
            let mut inputs = vec![];
            for input in tx {
                let p = Profile::new(input.method)?;
                let s = input.slots[0];
                let v = s.read(&proof)?;
                let signer = Signer::new(p.clone());
                let ends = signer.ends.clone();
                let (w, rev) = signer.sign(v.clone(), s.bits, input.mirror)?;
                grouped += usize::from(Some(w.len()) == p.grouped_items());
                assert_eq!(open(&p, &ends, &w, rev)?.rank, v);
                let actual = input_weight(&p, &ends, &w, rev)?;
                assert!(actual <= input.weight);
                inputs.push(actual);
            }
            weights.push(tx_weight(&inputs));
        }
        assert_eq!((weights.len(), grouped), (25, 275));
        assert_eq!(weights.iter().sum::<usize>(), wu);
        assert_eq!(weights.iter().map(|w| w.div_ceil(4)).sum::<usize>(), vb);
    }
    Ok(())
}

#[test]
fn exact_file_prices_match_counter_replays() -> Result<()> {
    let data: Vec<_> = (0..80000).map(|i| i as u8).collect();
    for (layout, wu, vb) in [
        (Layout::Compact, 9_268_941, 2_317_244),
        (Layout::CompactStrict, 9_636_785, 2_409_205),
        (Layout::Variable, 9_414_537, 2_353_643),
        (Layout::Strict, 9_785_841, 2_446_469),
        (Layout::Mirror, 10_111_775, 2_527_953),
    ] {
        let groups = plan(data.len(), layout, STANDARD)?;
        let size = payload_size(&groups, &data)?;
        assert_eq!((size.weight, size.vbytes), (wu, vb));
        if matches!(layout, Layout::Compact | Layout::CompactStrict) {
            assert_eq!((size.grouped, size.forward, size.reversed), (275, 23, 0));
        }
    }
    let groups = plan(268, Layout::Compact, STANDARD)?;
    assert!(payload_size(&groups, &data).is_err());
    assert!(payload_size(&groups, &data[..267]).is_err());
    Ok(())
}
