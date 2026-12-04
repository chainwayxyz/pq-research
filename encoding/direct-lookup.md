# Direct Winternitz-to-Lamport lookup

This converter releases independently sampled Lamport labels directly from small Winternitz symbols. It accepts the same serialized proof-byte stream as the dense converter. Each slot has a fixed roster and an exact bit range. [Rust implementation](winternitz/src/direct.rs)

## Block space and converter cost

| Full slot bits | Genuine placements | Full tx vB / original byte | Public converter B / slot / copy | Rust setup / evaluation per slot |
|---:|---:|---:|---:|---:|
| 8 | 360 | 96.82946 | **24,320** | 0.893 ms / 6 µs |
| 12 | 6,720 | 83.83480 | 371,456 | 15.34 ms / 16 µs |
| 16 | 75,600 | 76.91385 | 4,648,448 | 156.34 ms / 17 µs |
| 17 | 151,200 | 72.62624 | 9,246,784 | 298.45 ms / 19 µs |
| 19 | 604,800 | 70.21035 | 36,607,168 | 1.183 s / 19 µs |
| 20 | 1,663,200 | **70.01891** | 87,433,472 | 3.324 s / 20 µs |

The Rust times are single-worker release-build medians across three fresh setups per width. They include in-memory table generation and recovery from the witness with its public endpoint roster. Public material counts ciphertexts and both label locks per bit. Add 32 B of context per slot and copy, plus the shared endpoints and transport framing.

| Serialized proof bytes | Profile | Signer upper tx / vB | Public converter B per copy |
|---:|---|---:|---:|
| 7,944 | 8-bit | 8 / **769,213** | **193,198,080** |
| 13,995 | 20-bit | 10 / **979,911** | 489,452,576,256 |
| 13,995 | 19-bit | 10 / 982,691 | 215,708,943,872 |
| 13,995 | 17-bit then 19-bit | 11 / 998,977 | **141,622,449,664** |

The mixed schedule uses 6,698 bytes in 17-bit slots and 7,297 in 19-bit slots. It minimizes storage among those 17-byte-aligned splits under a 3,996,000 WU signer budget. One 13,995-byte proof always yields **111,960 input labels**. The final slot’s physical roster still determines its witness cost. [Rust calculator](winternitz/src/plan.rs)

## How a single opening releases the labels

1. Fix a public histogram of exponents and generate an independent random 32-byte start per chain. A symbol is a lexicographically ranked permutation of that histogram. Bitcoin checks distinct positions, fixed node widths, chain-end matches and multiplicities. All genuine placements have the same exponent sum. If an evaluator can move forward from one placement to another on every chain, equality of the sums forces every coordinate to agree.
2. Let the symbol carry $k$ bits and put $R=2^k$. For each genuine placement of raw rank $r$, hash its rank and **all** its ordered nodes with a copy-specific SHAKE256 domain to obtain a 32-byte opening key. For each canonical rank below $R$, publish a 64-byte ciphertext that uses that key to mask two independent tokens. Those tokens select the high and low halves of the symbol. Every surplus rank has its own 32-byte alias ciphertext, the XOR of its opening key with the canonical key for $r \bmod R$. All Bitcoin-valid genuine placements therefore decode, including surplus ranks.
3. For each half and each possible half value, its token unmasks the corresponding bit labels. All label pairs are sampled independently. Check SHA-256 of each selected label against the public lock for that wire and bit. The position of a bit in the payload fixes its wire. The funded range binds the exact bit length. For a short final slot, use its actual width for $k$, the alias modulus and the number of exported labels. Its SHAKE256 prefix also binds that short width. Within a slot, bit order is most-significant first.
4. For histogram capacity $A$ and half-widths $h_0=\lfloor k/2\rfloor, h_1=k-h_0$, the exact table and lock bytes are $64R + 32(A-R) + 32(h_0 2^{h_0}+h_1 2^{h_1}) + 64k$. The evaluator reads one canonical row, an alias row when needed, and two half rows. Enumeration is the expensive step in setup. No garbled rank-decoder gates are required. [Implementation](winternitz/src/direct.rs) · [Exhaustive 360-placement test, including every alias](winternitz/tests/encoding.rs)

## What the security argument covers

The claim is one-time output authentication with **honest setup, independent labels and ideal hash oracles**. The evaluator gets the fixed public rosters, dictionaries and locks. It can choose one classical message per master signing slot adaptively and make quantum hash queries throughout. A win releases an opposite label, any label for an unsigned slot, or an accepted opening inconsistent with the genuine opening at a signed slot. Equivalent selector serializations yield the same opening. The adversary may choose one target across all slots and copies at the end. This is a component proof sketch. The concrete SHA-256/SHAKE256 instantiation, malicious setup, disclosure of master chains during cut-and-choose, correlated Free-XOR labels and composition with a garbled recursive verifier require separate arguments. Signing two messages with one master key invalidates the game.

Model SHA-256 as one random function and the domain-separated SHAKE256 streams as an independent random oracle. Write $D=2^{256}$, $N$ for all chain nodes including endpoints, $L$ for all output labels including both choices, and $C$ for the number of slot/copy contexts. Count all slots sharing the oracle in the deployment being priced.

- Sample the $N$ nodes, $L$ labels and $L$ lock digests independently and program SHA-256 on each chain predecessor and label. Coupling with the real setup costs at most $[\binom{N+2L}{2}+\binom C2]/D$ for accidental aliases, including context collisions. Exposing published endpoints and lock digests leaves unrevealed, independently sampled secrets.
- The public lookup rows can be sampled uniformly. Sample canonical opening keys and half-tokens independently. Program each canonical vector query to its opening key, each alias vector query to its alias ciphertext XOR the canonical key, and each canonical or half-pad query to its ciphertext XOR its prescribed plaintext. Each address includes its function domain, slot/copy context and rank or side/value. This gives the real joint distribution up to the named collisions, even where several rows yield the same label.
- Compare to an oracle that activates programmed replies only when the required input is disclosed. At the sole signature, grant the evaluator every reachable suffix, its canonical key, both half-tokens and all selected labels for that slot and copy. Before a signature every vector contains a secret predecessor. After a signature the fixed-sum argument supplies a secret earlier node at a known coordinate for every other genuine vector. An inactive canonical or half-pad address requires a hidden 256-bit token. A vector, rank or half query specifies its own slot, copy and row, so in the reference experiment its squared query mass on a differing address is at most $1/D$ for that domain. Unary hash queries can target up to $N+L$ secret inputs. This independence is taken along the reference transcript, which reveals only selected secrets after the adversary chooses the message. Auxiliary tables from other protocols are outside this game.
- With $Q$ adversarial queries, add at most the largest chain verification cost plus two to obtain $q$. A query-by-query hybrid bounds the distinguishing contribution by $4q\sqrt{(N+L+2)/D}$. In the reference game, any fresh successful hashlock preimage or alternate chain opening must hit a chosen lock or merge into the sampled nodes. Allowing all those targets gives the multi-target quantum search term $(2q+1)^2(N+L)/D$. Add the alias term and cap at one. The final check is for one claimed forgery. [Quantum query hybrid](https://arxiv.org/abs/quant-ph/9701001) · [One-way-to-hiding and oracle reprogramming](https://www.shiftleft.org/papers/semiclassical/semiclassical.pdf) · [Parameter calculation](winternitz/src/direct.rs)

For $Q=2^{100}$, the resulting component success upper bounds are **0.00000901** for the 7,944-byte case, **0.00001239** for the mixed 13,995-byte case and **0.00005186** for 52 copies of the mixed case. These express success probability at a stated work budget. A separate analysis would be needed to claim a $2^{-100}$ failure probability or 100-bit soundness of a rollup proof.

## Reproduction

From the repository root, use the same Rust CLI for byte budgets, converter benchmarks and a Core regtest. Passing `--labels-to` evaluates every slot and writes all labels in proof order.

```sh
cargo test --release --locked
cargo run --release --locked -- size 13995 --method 17-19
cargo run --release --locked -- size 13995 --method 17-19 --copies 52
cargo run --release --locked -- convert --method d19 --repeats 3
cargo run --release --locked -- replay proof.bin --method d8 --bin-dir "$CORE_BIN" --recover-to recovered.bin --labels-to labels.bin
```
