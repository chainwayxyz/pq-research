# Comparing the one-time hash chains

This comparison isolates the chain check used by [compact](compact.md), [variable composition](variable.md), their strict variants and mirrored radix 101. It covers a second placement for a signed slot or a first placement for an unsigned slot. Different selector orderings for the same logical placement give the same proof bits. We also count a new raw preimage for that placement as a bad event.

## Model

Assume honest setup, independent uniform 32-byte starts and a quantum random oracle $H$ with $D=2^{256}$ possible outputs. Give the evaluator the funded rosters and endpoints. Allow a single adaptive **classical** signing request per slot and reveal all the selected chain suffixes. The evaluator can make quantum queries before and after signing and choose which slot to target at the end.

Count all $N$ chain nodes, including starts and endpoints, across all slots in this game. Include checking **one** final claimed opening in the query budget $q$. The only public material derived from the secrets in this experiment consists of the endpoints and the revealed suffixes. The public converter, verifier, funding authorization and any other protocol using the same keys are outside this experiment.

For each of these layouts, a signed placement has a fixed sum of distances to its endpoints. An unused endpoint has distance zero. If only forward hashing on revealed paths is possible, every distance can only decrease. Preserving the sum then forces equality at every coordinate. A different placement requires a longer path into at least one endpoint. Every compact leaf has the same 9,440-step sum, including the grouped leaf. Reversing the roster just changes its presentation. The earlier full layouts have a 9,790-step sum.

The raw witness rule matters for translation. In `variable`, the converter starts with the 32-byte hash of each opening. In `compact`, it uses the opening itself, including when only one hash remains. The signer supplies 32 bytes and the decoder requires 32 bytes and checks node pins. Script alone does not enforce the width under `compact`. Use `compact-strict` for the explicit onchain check. For an honestly generated roster a different starting string on a path of the same length is already covered by the oracle argument below. This does not imply that an arbitrary roster created from variable-length strings will translate.

## A chain-only bound

A query hybrid gives the following conservative upper bound in this model.

$$
\Pr[\text{different placement, new raw preimage or unsigned opening}]
\le \min\left(1,\frac{\binom{N}{2}+16 q^2 N}{D}\right).
$$

1. Sample all vertices independently and program a fresh random function on each chain predecessor to return its successor. Until a vertex repeats, this couples exactly to sampling starts and iterating a lazy random function. Charge $\binom{N}{2}/D$ for a repeat. In the following games track success **and** no repeat, without conditioning the sampling on distinctness.
2. Compare this fully programmed oracle to one that programs only the disclosed suffix edges, starting when each signature is issued. At any query in the latter experiment, undisclosed vertices are still independent of the transcript. The expected squared query mass on hidden predecessors is at most $N/D$, even with adaptively selected messages. A query can change the joint state in Euclidean norm by at most twice the square root of this mass. Summing over $q$ queries gives distance at most $2q\sqrt{N/D}$. Use the same collision tie-breaking for disclosed entries in both games.
3. Now replace the underlying random function at unprogrammed inputs by a function whose outputs avoid the set $T$ of all sampled vertices. To couple these experiments, draw the avoiding function first. Independently mark each address with probability $|T|/D$ and at marked addresses substitute a uniform member of $T$ to obtain an unrestricted random function. Disclosed edges take precedence in both experiments. The avoiding experiment is independent of the marks given the vertices, so the same query argument costs at most $2q\sqrt{N/D}$. The address domain may include all Script witness strings.
4. Without a repeated vertex, the last experiment has no successful forgery. No unprogrammed output enters $T$. Every path ending at an endpoint must follow a disclosed suffix. Each step along it has a unique possible predecessor, so fixing its distance fixes the raw input as well. This includes the one-step paths in the compact code. Apply the triangle inequality to the joint states, keeping classical choices and randomness in registers. The norm of the projection onto success without repetition in the fully programmed experiment is at most $4q\sqrt{N/D}$. Squaring and adding the repeat probability gives the bound. See the [quantum query hybrid argument](https://arxiv.org/abs/quant-ph/9701001).

## Like-for-like cost

For $2^{100}$ evaluator queries, take $q=2^{100}+9{,}790$ to cover the largest single check. These are success bounds at that query budget.

| Chain population | Nodes | Chain-only upper bound |
|---|---:|---:|
| One full slot, any of the five layouts | 38,582 | $8.57\times10^{-12}$ |
| 80,000 bytes, mirrored radix 101 | 12,245,662 | $2.72\times10^{-9}$ |
| 80,000 bytes, variable or strict | 11,622,830 | $2.59\times10^{-9}$ |
| 80,000 bytes, compact or compact-strict | 11,515,256 | $2.56\times10^{-9}$ |

The mirrored population is $317\cdot382\cdot101+192\cdot79$. The earlier variable population is $301\cdot382\cdot101+144\cdot67$. The compact population is $298\cdot382\cdot101+220\cdot81$. Other proof lengths require their own final-slot counts.

For other proof lengths, `cargo run --release --locked -- size 80000 --details` prints the node count for the requested size. Change the byte count and compare with `--method mirror`. The final-slot search limits the chain count, chain depth and verification work at each slot to the corresponding values in the mirrored plan. Sharing a roster across verifier copies leaves the chain count unchanged.

This calculation compares the one-time chain component only. The dense converter publishes additional functions of undisclosed nodes. Extending the independence argument to those tables, their garbled rank decoder and the STARK verifier requires a separate reduction. The [direct dictionary](direct-lookup.md) has a distinct argument that includes its own auxiliary tables.
