# Efficient Bitcoin encoding for Garbled STARK verifiers

The current full-transaction rate is **95,811 vB / 3,024 original bytes = 31.68353 vB per proof byte** for mirrored radix 101. Multiply the serialized proof length by that rate for an estimate. For **80,000 bytes**, the estimate is **2,534,683 vB** and the signer upper budget is **2,535,121 vB in 27 standard Assert transactions**. A Bitcoin Core 31.1 regtest replay of an 80,000-byte repeating counter used **2,527,953 vB (10,111,775 WU) in three blocks** and recovered the complete byte stream. The figures cover spending previously funded inputs and one output per Assert. Funding, settlement and future PQ authorization have separate costs. [Integer calculator](winternitz/src/plan.rs) · [Core replay](winternitz/src/replay.rs)

A *signed byte* is one original proof byte. It produces eight 32-byte active Lamport labels per verifier copy. A *slot* has its own one-time signing key and a funded range of proof bits. The last slot signs exactly its remaining bits. An 80,000-byte proof has 317 full 252-byte slots and one 116-byte tail. The tail uses the radix-79 roster with a 928-bit rank limit. The roster still incurs its full Script and witness costs. The garbled verifier can combine the **640,000 labels** from all 27 transactions in proof order.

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
| Mirrored radix 101 | 252 / 2,016 | 95,811 / 3,024 | **31.68353** | 99,291,808 | 2.945 / 1.593 |
| Batched radix 79 | 121 / 968 | 97,302 / 2,904 | 33.50620 | 27,459,904 | 0.727 / 0.372 |
| Batched radix 70 | 76 / 608 | 98,107 / 2,812 | 34.88869 | 12,813,184 | 0.326 / 0.161 |
| Batched radix 47 | 44 / 352 | 99,585 / 2,684 | 37.10320 | 5,056,768 | 0.119 / 0.058 |
| Batched mixed-stage | 20 / 160 | 99,190 / 2,380 | **41.67647** | 14,094,176 | 0.656 / 0.397 |
| Batched radix 25 | 20 / 160 | 99,522 / 2,340 | 42.53077 | 1,289,376 | 0.036 / 0.020 |
| Batched radix 16 | 20 / 160 | 99,694 / 2,220 | 44.90721 | **1,154,816** | 0.039 / 0.022 |

The fixed-composition profiles encode proof bits as the positions of public digit multiplicities among independent SHA-256 chains. The evaluator can move forward from a disclosed node. Changing the placement must also move backward somewhere because the exponent sum is fixed. Threshold tables convert the reachable suffixes into authenticated digit labels. A sealed garbled circuit decodes their rank, checks the slot’s range and exports exactly one active label per proof bit. The mixed-stage code also permits selected equal-sum histogram changes. [Placement codec](winternitz/src/codec.rs) · [Threshold translation](winternitz/src/translate.rs) · [Garbled rank circuit](winternitz/src/circuit.rs)

Batching shares a Tapscript among several independent slots within the 1,000-item stack limit. Radix 101 offers forward and reversed rosters in two committed leaves. The signer chooses the cheaper presentation and the receiver restores the original wire order. Transaction grouping uses the 400,000 WU standard transaction ceiling and rounds each transaction’s vsize separately. [Layout and budgets](winternitz/src/plan.rs) · [BIP342 resource limits](https://bips.dev/342/#resource-limits)

A direct lookup alternative uses independent labels and eliminates the garbled rank decoder for small slots. For example, the 8-bit profile uses 24,320 public bytes per slot and has a full-transaction rate of 96.82946 vB per original byte. The component argument assumes honest setup, one signature per master and ideal hash oracles. An end-to-end post-quantum reduction for the dense converter and garbled verifier remains open. [Direct lookup rates, Rust timings and security argument](direct-lookup.md)

## Reproduce the measurements

Run from the repository root. The calculator accepts exact byte lengths. The replay accepts any proof file and treats it as a single byte stream. To write every label from confirmed transactions, pass `--labels-to`. The file contains consecutive 32-byte labels, most-significant bit first. The replay stores the public converters in a temporary directory until their inputs confirm. Budget temporary storage using the per-slot table sizes above.

```sh
cargo test --release --locked
CORE_BIN="$CORE_BIN" cargo test --release --locked --test regtest -- --ignored
cargo run --release --locked -- size 80000 81920
cargo run --release --locked -- convert --method 101 --repeats 3
cargo run --release --locked -- replay proof.bin --bin-dir "$CORE_BIN" --recover-to recovered.bin
cargo run --release --locked -- replay proof.bin --method 25 --bin-dir "$CORE_BIN" --recover-to recovered.bin --labels-to labels.bin
```

In the 80,000-byte replay we checked all proof bytes and the final 928 labels. A second replay exercised **every converter** for a 2,341-byte counter with radix 25. Its **two transactions used 100,431 vB** and produced a 599,296-byte file containing all **18,728 labels**, including the eight labels for the last byte. Both runs spent a selected Lamport hashlock and checked that the opposite lock rejected the same preimage. Regtest uses disposable Taproot internal keys. A deployment requires a PQ-secure output that binds the slot roster and bit ranges.
