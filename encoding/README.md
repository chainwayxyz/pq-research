# Efficient Bitcoin encoding for Garbled STARK verifiers

The default `variable` layout spends **94,167 vB per 3,186 original proof bytes** in a full standard transaction, or **29.55650 vB/B**. That reduces the mirrored radix-101 budget by **6.71%**. Use the [integer calculator](winternitz/src/plan.rs) for the exact proof length. It prices the last slot and rounds each transaction separately.

| Layout | Full tx vB/B | 80,000 B upper budget | Standard Asserts | 80,000 B counter replay |
|---|---:|---:|---:|---:|
| `variable` (default) | **29.55650** | **2,364,921 vB** | 26 | **2,353,643 vB** |
| `strict` | 30.71657 | 2,457,747 vB | 26 | 2,446,469 vB |
| `mirror` (original radix 101) | 31.68353 | 2,535,121 vB | 27 | 2,527,953 vB |

All three use 32-byte starts, signer openings, endpoints and labels. Each full slot uses 382 independent chains of 100 SHA-256 steps, with 308 openings and a fixed 9,790 verification steps. The new layouts redistribute 98 steps among openings to encode **2,124 bits per slot**, up from 2,016. In `variable`, the first hash gives a 32-byte node for any permitted raw item. Use `strict` to retain the explicit 32-byte raw witness checks in Script. Its full-transaction saving is **3.05%**. [Codebook, Script and converter](variable.md) · [One-time chain security in the quantum random-oracle model](chain-security.md)

A *signed byte* is one original proof byte. It produces eight 32-byte active Lamport labels per verifier copy. A *slot* has its own one-time signing key and funded proof-bit range. For 80,000 bytes, 301 full 2,124-bit slots and one 676-bit tail yield **640,000 labels**. The offchain converter material is **21.24 GB per copy**, down from 31.50 GB. Each Assert spends previously funded inputs and creates one output. Funding, settlement and PQ authorization have separate costs. [Core replay](winternitz/src/replay.rs)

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
| Variable composition | 265½ / 2,124 | 94,167 / 3,186 | **29.55650** | 70,525,408 | 2.613 / 1.482 |
| Variable composition with raw length checks | 265½ / 2,124 | 97,863 / 3,186 | 30.71657 | 70,525,408 | 2.286 / 1.339 |
| Mirrored radix 101 | 252 / 2,016 | 95,811 / 3,024 | 31.68353 | 99,291,808 | 3.854 / 2.178 |
| Batched radix 79 | 121 / 968 | 97,302 / 2,904 | 33.50620 | 27,459,904 | 0.727 / 0.372 |
| Batched radix 70 | 76 / 608 | 98,107 / 2,812 | 34.88869 | 12,813,184 | 0.326 / 0.161 |
| Batched radix 47 | 44 / 352 | 99,585 / 2,684 | 37.10320 | 5,056,768 | 0.119 / 0.058 |
| Batched mixed-stage | 20 / 160 | 99,190 / 2,380 | **41.67647** | 14,094,176 | 0.656 / 0.397 |
| Batched radix 25 | 20 / 160 | 99,522 / 2,340 | 42.53077 | 1,289,376 | 0.036 / 0.020 |
| Batched radix 16 | 20 / 160 | 99,694 / 2,220 | 44.90721 | **1,154,816** | 0.039 / 0.022 |

The first three rows were timed on the same AMD EPYC 9V74 host under concurrent load. The two variable layouts use the same offchain algorithm and reuse only the public circuit topology. Their timing differences reflect run-to-run variation. Timings in the other rows are the earlier measurements.

The fixed-composition profiles encode proof bits as the positions of public digit multiplicities among independent SHA-256 chains. The evaluator can move forward from a disclosed node. Changing the placement must also move backward somewhere because the exponent sum is fixed. Threshold tables convert the reachable suffixes into authenticated digit labels. A sealed garbled circuit decodes their rank, checks the slot’s range and exports exactly one active label per proof bit. The mixed-stage code also permits selected equal-sum histogram changes. [Placement codec](winternitz/src/codec.rs) · [Threshold translation](winternitz/src/translate.rs) · [Garbled rank circuit](winternitz/src/circuit.rs)

Batching shares a Tapscript among several independent slots within the 1,000-item stack limit. The two variable layouts and radix 101 offer forward and reversed rosters in two committed leaves. The signer chooses the cheaper presentation and the receiver restores the original wire order. Transaction grouping uses the 400,000 WU standard transaction ceiling and rounds each transaction’s vsize separately. [Layout and budgets](winternitz/src/plan.rs) · [BIP342 resource limits](https://bips.dev/342/#resource-limits)

A direct lookup alternative uses independent labels and eliminates the garbled rank decoder for small slots. For example, the 8-bit profile uses 24,320 public bytes per slot and has a full-transaction rate of 96.82946 vB per original byte. The component argument assumes honest setup, one signature per master and ideal hash oracles. An end-to-end post-quantum reduction for the dense converter and garbled verifier remains open. [Direct lookup rates, Rust timings and security argument](direct-lookup.md)

## Reproduce the measurements

Run from the repository root. The calculator accepts exact byte lengths. Add `--details` to count all chain nodes and price the public converters without generating keys. Add `--copies N` for multiple verifier copies, which share the same chain roster. The `convert` command benchmarks a single slot. It accepts a file of up to 265 whole bytes with the new profiles. Use `replay` for larger files or an exact plan spanning several slots.

```sh
cargo test --release --locked
cargo run --release --locked -- size 3186 80000 81920 --details
cargo run --release --locked -- size 80000 --method strict --details
cargo run --release --locked -- size 80000 --method mirror --details
cargo run --release --locked -- convert --method variable --repeats 3
cargo run --release --locked -- convert --method strict --repeats 3
cargo run --release --locked -- convert --method 101 --repeats 3
```

Set `CORE_BIN` to the directory containing `bitcoind` and `bitcoin-cli` for the regtest checks. Replay reads a proof file as one bit stream. By default it verifies all proof bytes and evaluates the final converter. Add `--all-slots` to check every converter, or `--labels-to` to also write consecutive 32-byte labels in proof order, most-significant bit first. The 80,000-byte run stores over 21.24 GB of temporary files until confirmation. Allow at least 23 GB free for converters, serialization and regtest.

```sh
CORE_BIN="$CORE_BIN" cargo test --release --locked -- --ignored
out=$(mktemp -d)
python3 -c 'import sys; sys.stdout.buffer.write((bytes(range(256)) * 313)[:80000])' > "$out/proof.bin"
cargo run --release --locked -- replay "$out/proof.bin" --bin-dir "$CORE_BIN" \
    --recover-to "$out/recovered.bin" --labels-to "$out/labels.bin"
cmp "$out/proof.bin" "$out/recovered.bin"
wc -c "$out/labels.bin"
```

Bitcoin Core 32.1 accepted the 80,000-byte counter under its standard policy in three publication blocks for each layout. The default replay used **9,414,537 WU** and the strict replay used **9,785,841 WU**. Both recovered every byte and authenticated all **640,000 labels** in proof order, totaling 20,480,000 bytes. The mirrored replay used **10,111,775 WU** and checked the final 928 labels, reproducing the earlier Core 31.1 result. The proof and weights are deterministic. Fresh keys give a different label file on each run.

We also replayed the first **65,104 bytes** of the same counter to match the GOAT input length. These runs recovered the bytes and authenticated the final slot. They measure publication at that length without executing a STARK verifier. Block counts depend on how whole transactions fit together.

| Layout | Standard Asserts | Upper budget | Replay | Publication blocks |
|---|---:|---:|---:|---:|
| `variable` | 21 | 1,924,612 vB | 1,915,445 vB | 2 |
| `strict` | 21 | 2,000,154 vB | 1,990,987 vB | 3 |
| `mirror` | 22 | 2,064,046 vB | 2,058,197 vB | 3 |

The Core tests also exercise the reverse leaf, half-byte boundaries and a four-bit tail across two transactions. They reject a damaged opening and a shift outside the mobile pool, spend a selected Lamport hashlock and check that the opposite lock rejects the same preimage. The radix-25 regression covers 18,728 labels for a 2,341-byte counter across two transactions using 100,431 vB. Regtest uses disposable Taproot internal keys. Deployment requires a PQ-secure output that binds the slot roster and bit ranges.

For comparison, `--direct-miner` raises the transaction limit to 3,996,000 WU. This requires miner cooperation. The same counter used three oversized transactions and 2,352,405 vB under `variable`, or 2,445,231 vB under `strict`. These runs recovered all bytes and translated the final 676 bits. The tables above use standard transactions throughout.
