# Efficient Bitcoin encoding for Garbled STARK verifiers

For 80,000 proof bytes the opt-in [direct lookup](sealed-direct.md) budgets **4.881875 vB/B** and the [staged Winternitz method](sealed.md) budgets **9.310775 vB/B**. Both publish the encrypted openings first. Bitcoin checks a strict Winternitz release and the evaluator checks each proof opening offchain. Use the single-stage layouts below when Script must enforce every proof opening.

| Staged publication for 80,000 proof bytes | Standard transactions | Upper vB | vB/B | Public converter B |
|---|---:|---:|---:|---:|
| `sealed-direct` | 6 | **390,550** | **4.881875** | 17,768,448,000 |
| `sealed` | 10 | 744,862 | 9.310775 | 17,894,078,496 |

Both rows include the proof-dependent commitment, every carrier and the full 512-bit release across eight P2WSH inputs. They assume honest one-time signing, a pre-agreed setup and availability of the prior ciphertext. A release by itself does not enforce a valid packet. The [direct component comparison](sealed-direct.md#one-time-component-argument) and [chain comparison](chain-security.md) have different scopes. Neither is an end-to-end bridge security proof. Recompute the budgets with `python3 encoding/check_sealed.py`.

Under the existing inline rules, [any histogram with these full-width checks costs over 25 vB/B](compact.md#why-changing-the-inline-histogram-cannot-reach-25-vbb) in the worst case, even without selectors or transaction framing.

The default `compact` layout publishes **268 proof bytes per one-time slot**. The signer can budget **94,392 vB for a full 3,216-byte standard Assert**, or **29.35075 vB/B**. This saves 7.36% against mirrored radix 101. The [calculator](winternitz/src/plan.rs) prices the actual last slot and rounds each transaction separately. An 80,000-byte counter measured **28.96555 vB/B** in Bitcoin Core.

| Layout | Full tx upper vB/B | 80,000 B upper budget | Standard Asserts | 80,000 B counter replay |
|---|---:|---:|---:|---:|
| `compact` (default) | **29.35075** | **2,348,428 vB** | **25** | **2,317,244 vB** |
| `compact-strict` | 30.50000 | 2,440,389 vB | 25 | 2,409,205 vB |
| `variable` | 29.55650 | 2,364,921 vB | 26 | 2,353,643 vB |
| `strict` | 30.71657 | 2,457,747 vB | 26 | 2,446,469 vB |
| `mirror` (original radix 101) | 31.68353 | 2,535,121 vB | 27 | 2,527,953 vB |

**Choose the acceptance rule before funding.** All five signers use 32-byte openings. Use `compact-strict` to keep the original explicit 32-byte raw witness checks in Script. It saves 3.74% on full transactions. In `compact`, Script checks the hash paths and the offchain converter requires 32-byte openings and authenticates every supplied node. This relies on honest chain generation and the hash assumptions in the [one-time security argument](chain-security.md). Existing commitments keep their original method. Each new slot needs fresh keys and a commitment to its leaves and bit range.

Each full slot keeps 382 independent chains of 100 SHA-256 steps, 308 openings and 74 omissions. The compact methods redistribute 144 steps, with a fixed total of 9,440 verification hashes. A shorter script groups these steps where possible. Two universal scripts cover every rank. All three release the same logical proof bits. For this nominal histogram and set of movable openings, [268 whole bytes is the maximum per slot](compact.md#maximum-payload-for-this-profile) even with arbitrary redistribution of those 144 steps. [Compact code and weight derivation](compact.md) · [Earlier variable composition](variable.md)

A *signed byte* is one original proof byte. It produces eight 32-byte Lamport labels per verifier copy. For 80,000 bytes, 298 full slots and a 136-byte tail produce **640,000 authenticated labels**. The public converter material is **17,894,078,496 bytes per copy**, down from 21,243,578,336 in `variable` and 31,502,961,760 in `mirror`. Funding, settlement and PQ authorization have separate costs. The dense converter and garbled verifier still lack an end-to-end post-quantum security reduction.

## Published WOTS-to-Lamport results

The vB/B column divides reveal transaction vsize by original payload bytes. The antichain source estimate is marginal and appears separately below the table. Different node widths, transaction authorizations, copy counts and output scripts affect these comparisons.

| Paper and method | Original bytes | Assert or reveal vB | vB/B | Off-chain measurement |
|---|---:|---:|---:|---|
| Sergeevitch et al., Shamir translation in BABE | 63.5 (508 bits) | 3,748 | **59.02362** | 97.93 MiB for the reported pipeline, 7.60 s setup across 181 copies, 636.3 ms verification across seven |
| Same paper, Lamport baseline | 63.5 | 9,240 | 145.51181 | 45.57 MiB, 2.52 s setup, 108.9 ms verification |
| Duan et al., translated WOTS, three-bit digits | 65,104 | 3,933,134 in 41 tx | **60.41309** | 953,151,840 B translation table for one verifier input-key set |
| Same GOAT input, antichain (2,16) | 65,104 | 5,928,181 in 66 tx | 91.05709 | The source construction reports 256 B of table per bit at these parameters |
| Same GOAT input, Lamport | 65,104 | 8,638,098 in 87 tx | 132.68152 | One disclosed preimage per bit |

- **Shamir translation.** Sergeevitch et al. use the signed checksum to determine how many secret shares the evaluator can recover for each candidate label. They prove adaptive privacy in their stated model. Their BABE Assert uses 20-byte nodes. The two 9,869-vB ChallengeAsserts are separate dispute moves. The storage and timing figures describe the authors' multi-copy pipeline. [Paper, §§4–8 and §10, Tables 1–2 and Figure 6](https://eprint.iacr.org/2026/1684)
- **Antichain encoding.** Tiwari and Feickert assign a digit to several chain positions. Changing the digit requires moving backwards on at least one chain. The (2,16) source estimate quoted by GOAT is 11.31 vB/bit, or **90.48 vB/B marginal**, with 0.256 kB of tables per bit. Larger parameter choices spend more off-chain storage. [Antichain Winternitz](https://eprint.iacr.org/2026/1568) · [GOAT, Appendix A.4](https://eprint.iacr.org/2026/2877)
- **GOAT’s transaction comparison.** The authors serialized reveals for exactly 520,832 input bits and executed the leaves. Their totals include a separate 64-byte Schnorr authorization per WOTS input. They distinguish these serializations from a Bitcoin Core replay. The 1,830 B/bit WOTS table and 2.81 GB verifier tables have different functions. [GOAT, Tables 3 and 5, §5.2 and Appendix A.4](https://eprint.iacr.org/2026/2877)

## Bitcoin Script implementations

The pinned bitcoin-scripts implementation ranks a 20-byte message into a permitted assignment of chain positions. Its mixed-stage construction encodes across 32,768 possible histograms. Our port uses full-width SHA-256 chains and translates their assignments back to the original bit labels. [Winternitz implementations](https://github.com/solving-bitcoin/bitcoin-scripts/tree/6ac634f2c2e10d2ada272adada36cc27aeae9af7/src/signatures/winternitz)

| Upstream 20-byte profile | Script B | Maximum serialized signature B | Combined B |
|---|---:|---:|---:|
| Mixed-stage constant-sum, staged guard | 1,490 | 844 | **2,334** |
| Constant-composition HASH160, isolated | 1,598 | 802 | 2,400 |

These figures count fragment and signature bytes. The upstream starts are 16 B and the endpoints in these profiles are 20 B. A separately recorded one-input, one-output constant-composition spend was 703 vB for the varied-message fixture, or **35.15 vB/B**. That is an actual spend with shorter parameters. The experiments below use 32-byte starts, openings and endpoints. [Mixed-stage benchmark](https://github.com/solving-bitcoin/bitcoin-scripts/tree/6ac634f2c2e10d2ada272adada36cc27aeae9af7/src/signatures/winternitz/constant_sum_mixed) · [Constant-composition benchmark and Core replay](https://github.com/solving-bitcoin/bitcoin-scripts/tree/6ac634f2c2e10d2ada272adada36cc27aeae9af7/src/signatures/winternitz/constant_composition)

## Our full-width experiments

The on-chain columns are signer-size upper budgets for one full standard transaction. Converter bytes are public material per full slot per copy. Setup and evaluation times are single-worker medians over three fresh slots using the Rust release build on x86-64. Setup starts with prepared master chains. Evaluation includes validating the opening and authenticating all its output labels. [Converter](winternitz/src/converter.rs) · [Tapscript and weight accounting](winternitz/src/script.rs)

| Winternitz method | Original B / active labels per slot | Full tx vB / original B | vB/B | Public converter B per slot | Rust setup / evaluation, s |
|---|---:|---:|---:|---:|---:|
| Compact | 268 / 2,144 | 94,392 / 3,216 | **29.35075** | 59,939,968 | 1.573 / 0.747 |
| Compact with raw length checks | 268 / 2,144 | 98,088 / 3,216 | 30.50000 | 59,939,968 | 1.763 / 0.793 |
| Variable composition | 265½ / 2,124 | 94,167 / 3,186 | 29.55650 | 70,525,408 | 2.613 / 1.482 |
| Variable composition with raw length checks | 265½ / 2,124 | 97,863 / 3,186 | 30.71657 | 70,525,408 | 2.286 / 1.339 |
| Mirrored radix 101 | 252 / 2,016 | 95,811 / 3,024 | 31.68353 | 99,291,808 | 3.854 / 2.178 |
| Batched radix 79 | 121 / 968 | 97,302 / 2,904 | 33.50620 | 27,459,904 | 0.727 / 0.372 |
| Batched radix 70 | 76 / 608 | 98,107 / 2,812 | 34.88869 | 12,813,184 | 0.326 / 0.161 |
| Batched radix 47 | 44 / 352 | 99,585 / 2,684 | 37.10320 | 5,056,768 | 0.119 / 0.058 |
| Batched mixed-stage | 20 / 160 | 99,190 / 2,380 | **41.67647** | 14,094,176 | 0.656 / 0.397 |
| Batched radix 25 | 20 / 160 | 99,522 / 2,340 | 42.53077 | 1,289,376 | 0.036 / 0.020 |
| Batched radix 16 | 20 / 160 | 99,694 / 2,220 | 44.90721 | **1,154,816** | 0.039 / 0.022 |

The compact measurements used Rust 1.100.1 on an AMD EPYC 9V74. The two compact layouts share their offchain algorithm. Only public circuit topology is cached. Run-to-run load affects the timings. The remaining rows retain the earlier measurements.

The fixed-composition profiles encode proof bits as the positions of public digit multiplicities among independent SHA-256 chains. The evaluator can move forward from a disclosed node. Changing the placement must also move backward somewhere because the exponent sum is fixed. Threshold tables convert the reachable suffixes into authenticated digit labels. A sealed garbled circuit decodes their rank, checks the slot’s range and exports exactly one active label per proof bit. The mixed-stage code also permits selected equal-sum histogram changes. [Placement codec](winternitz/src/codec.rs) · [Threshold translation](winternitz/src/translate.rs) · [Garbled rank circuit](winternitz/src/circuit.rs)

Batching shares a Tapscript among several independent slots within the 1,000-item stack limit. The four variable-composition layouts and mirrored radix 101 offer forward and reversed rosters. The compact tree adds a grouped forward leaf. The signer chooses the cheaper presentation and the receiver restores the original wire order. Transaction grouping uses the 400,000 WU standard transaction ceiling and rounds each transaction’s vsize separately. [Layout and budgets](winternitz/src/plan.rs) · [BIP342 resource limits](https://bips.dev/342/#resource-limits)

A direct lookup alternative uses independent labels and eliminates the garbled rank decoder for small slots. For example, the 8-bit profile uses 24,320 public bytes per slot and has a full-transaction rate of 96.82946 vB per original byte. The component argument assumes honest setup, one signature per master and ideal hash oracles. An end-to-end post-quantum reduction for the dense converter and garbled verifier remains open. [Direct lookup rates, Rust timings and security argument](direct-lookup.md)

## Reproduce the measurements

From the repository root, run `python3 encoding/check_compact.py` for an independent arithmetic check of the 80,000-byte examples. It uses the Python standard library and needs no keys or node.

The Rust calculator accepts exact byte counts. Use `--details` to count chain nodes and public converter bytes without generating keys. Use `--copies N` to price independent verifier copies sharing the same roster. Use `size --payload proof.bin --details` to calculate the exact signer size and leaf choices for a local proof with the replay transaction shape. It needs no keys, converter setup or node. The `convert` benchmark accepts an optional `--payload` file of up to 268 bytes with the compact profiles. Use `replay` for an exact multi-slot plan.

```sh
cargo test --release --locked
cargo run --release --locked -- size 3216 80000 81920 --details
cargo run --release --locked -- size 80000 --method compact-strict --details
cargo run --release --locked -- size 80000 --method variable --details
cargo run --release --locked -- size 80000 --method mirror --details
cargo run --release --locked -- size 65104 --method compact-strict --pack-blocks
cargo run --release --locked -- convert --method compact --repeats 3
cargo run --release --locked -- convert --method compact-strict --repeats 3
```

Set `CORE_BIN` to the directory containing `bitcoind` and `bitcoin-cli`. The extended tests include a sweep of the final-slot circuits. Replay reads a file as one bit stream, recovers every byte from mined transactions and evaluates the final converter. Add `--all-slots` to check every converter, or `--labels-to` to check them all and write consecutive 32-byte labels in proof order, most-significant bit first. For 80,000 bytes allow at least 20 GB free for one compact replay with all converters, including temporary files and regtest.

```sh
CORE_BIN="$CORE_BIN" cargo test --release --locked -- --ignored
out=$(mktemp -d)
python3 -c 'import sys; sys.stdout.buffer.write((bytes(range(256)) * 313)[:80000])' > "$out/proof.bin"
for method in compact compact-strict; do
    cargo run --release --locked -- size --payload "$out/proof.bin" --method "$method" --details
    cargo run --release --locked -- replay "$out/proof.bin" --bin-dir "$CORE_BIN" \
        --method "$method" --recover-to "$out/$method.bin" --labels-to "$out/$method.labels"
    cmp "$out/proof.bin" "$out/$method.bin"
    wc -c "$out/$method.labels"
done
```

### Bitcoin Core 32.1 regtest

The 80,000-byte counter used **9,268,941 WU** under `compact` and **9,636,785 WU** under `compact-strict`. Both confirmed in three publication blocks. The grouped leaf handled 275 full slots. The other 23 used the universal forward leaf. Each run recovered all bytes and authenticated 640,000 labels totaling 20,480,000 bytes. New setups generate new labels. The payload fixes the weights.

The width checks cost four script bytes per opening in the compact profiles. The actual weights depend on the selector values and which leaf is available. These additional 80,000-byte replays used 25 standard Asserts each and checked the recovered bytes and final 1,088 labels.

| Input | Compact vB | Compact vB/B | Compact-strict vB | Compact-strict vB/B |
|---|---:|---:|---:|---:|
| All zero bytes | 2,295,838 | 28.69797 | 2,387,799 | 29.84749 |
| SHAKE256 output | 2,317,367 | 28.96709 | 2,409,328 | 30.11660 |
| All `ff` bytes | 2,335,447 | 29.19309 | 2,427,408 | 30.34260 |

The SHAKE256 input was the ASCII string `pq-research/compact-measurement/v1`, with 80,000 output bytes. These synthetic fixtures measure publication and translation. The harness does not verify a STARK.

For comparison with the GOAT input length, the first **65,104 bytes** of the counter gave the following results. These runs authenticated the final slot. Whole transactions must fit in a block. The optional `--pack-blocks` flag splits groups only if doing so reduces the number of blocks predicted from the upper weights, in proof order, using a 3,996,000 WU budget. Actual block contents and miner ordering can differ.

| Layout | Standard Asserts | Upper budget | Replay | Publication blocks |
|---|---:|---:|---:|---:|
| `compact` | 21 | **1,911,187 vB** | **1,885,803 vB** | 2 |
| `compact-strict` | 21 | 1,986,027 vB | 1,960,643 vB | 2 |
| `compact-strict --pack-blocks` | 22 | 1,986,081 vB | 1,960,697 vB | 2 |
| `variable` | 21 | 1,924,612 vB | 1,915,445 vB | 2 |
| `strict` | 21 | 2,000,154 vB | 1,990,987 vB | 3 |
| `mirror` | 22 | 2,064,046 vB | 2,058,197 vB | 3 |

For `compact-strict` at this length the extra transaction costs 54 vB. It reduces the upper-weight prediction from three blocks to two. The measured counter already fit in two without splitting.

The [Core tests](winternitz/tests/regtest.rs) exercise all three compact leaves, cross-transaction recovery and the earlier half-byte slot boundaries. The [replay harness](winternitz/src/replay.rs) checks rejection of a damaged opening and an out-of-pool shift, spends a selected Lamport hashlock and verifies that the opposite lock rejects the same label. Regtest uses disposable Taproot internal keys. Deployment requires a PQ-secure output binding the roster and proof ranges.

For direct miner submission, `--direct-miner` raises the transaction limit to 3,996,000 WU. This requires miner cooperation. Three oversized transactions used 2,316,059 vB for the 80,000-byte counter under `compact` and 2,408,020 vB under `compact-strict`. These runs checked the recovered bytes and final 1,088 labels. All tables above use standard transactions.
