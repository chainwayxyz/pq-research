# Compact variable-composition Winternitz

One full slot signs **2,144 bits (268 bytes)**. Twelve full inputs fit a standard Assert. The signer budgets **29.35075 vB per proof byte**, or **30.50000** with mandatory 32-byte Script checks. The offchain evaluator recovers 2,144 authenticated labels in either case.

| One full slot | Mirrored radix 101 | Variable or strict | Compact or compact-strict |
|---|---:|---:|---:|
| Independent chains | 382 | 382 | 382 |
| SHA-256 steps per complete chain | 100 | 100 | 100 |
| Openings / omissions | 308 / 74 | 308 / 74 | 308 / 74 |
| Verification hashes | 9,790 | 9,790 | 9,440 |
| Payload bits | 2,016 | 2,124 | **2,144** |
| Public converter bytes per copy | 99,291,808 | 70,525,408 | **59,939,968** |

## Funding and security

Generate each chain independently from a uniform 32-byte start $s_i$. Its endpoint is $E_i=H^{100}(s_i)$ for SHA-256 $H$. For digit $d<100$, reveal $H^d(s_i)$ and check the remaining $100-d$ steps. Digit 100 means the endpoint alone is available. This uses all 100 nonzero distances, including distance one. The evaluator pins the **raw** node as well as every node through the endpoint.

- `compact-strict` executes `OP_SIZE <32> OP_EQUALVERIFY` on every opening. Use it when the funding contract must enforce the original raw width.
- `compact` omits those four bytes per opening. The signer still emits 32 bytes and the offchain decoder requires 32 bytes. With honest setup, reaching a committed endpoint from a different raw string at the same distance is included in the [chain-only quantum bound](chain-security.md). Script alone would accept a different width if its hash path matched.

The fixed sum matters. Forward hashing can only reduce a revealed distance. Preserving the total forces equality at all 382 coordinates. Every leaf uses the same ordered logical chains and work sum. Reordering checks or grouping hashes cannot authorize a second message using only forward steps. A full slot has the same 38,582-node population as before, and verifying a proposed opening uses fewer hashes.

**Use a fresh roster for every slot and sign only once.** Fund the complete set of [leaves](winternitz/src/script.rs) and bind the method, ordered endpoints, exact bit range, verifier copies and converter commitments before signing. The leaves are independent of the proof. Existing funding and converter tapes keep their original method. The regtest internal key is disposable. Real deployment requires PQ-secure authorization.

The chain bound assumes honest generation and excludes auxiliary converter data. There is no end-to-end quantum reduction here for the dense translation tables, garbling or STARK verifier. The [replays](README.md#bitcoin-core-321-regtest) establish correct publication and recovery on synthetic data.

## Codebook and capacity

The [integer codec](winternitz/src/variable.rs) defines two public arrays, `NOMINAL` and `MOVABLE`. For digit $d=0,\ldots,99$, let $b_d$ be its nominal multiplicity and $m_d\le b_d$ its number of movable openings. The arrays sum to 308 and 120 respectively. The other 188 openings have fixed distances. The nominal work is 9,296 hashes.

Let $f_d$ count extra steps crossing from digit $d$ to $d-1$. The actual multiplicity is $c_d=b_d+f_{d+1}-f_d$. Prefix sums recover the crossings uniquely. We require

$$
f_0=f_{100}=0,\quad 0\le f_d\le 5,\quad
f_d\le f_{d+1}+m_d,\quad \sum_{d=1}^{99} f_d=144.
$$

Thus the work is $9{,}296+144=9{,}440$. These constraints admit many histograms. For comparison, ignoring all Script and coding constraints except the roster size, opening count, distance range and total work gives

$$
\left\lfloor\log_2\left(\binom{382}{308}
\left[x^{9440}\right]\,\bigl(x+\cdots+x^{100}\bigr)^{308}\right)\right\rfloor=2{,}192.
$$

This is an upper bound on **bits for those parameters**. The 2,144-bit construction uses 97.8% of that bit count. It does not establish a global optimum for transaction weight.

### Integer ranking

At stage $d$ write $a=f_d$, $b=f_{d+1}$ and $q=\sum_{j=d+1}^{100} f_j$. There are $n-a$ free positions where $n=382-\sum_{j<d} b_j$. Choose $k=b_d+b-a$ of them. The radix is $R=\binom{n-a}{k}$. The local rank of increasing zero-based pool positions $j_1,\ldots,j_k$ is $I=\sum_{t=1}^{k}\binom{j_t}{t}$.

For $x=100-d$ the retained $q$ values are 32 consecutive integers starting at

$$
\min\left(113,\max\left(0,
\left\lfloor x(18500-36x)/10000\right\rfloor-17\right)\right).
$$

This window limits lookup table sizes. Its coefficients are a design choice. The integer recurrence verifies capacity exactly.

1. Give the terminal state $(0,0)$ capacity one. A missing state or an inadmissible transition has capacity zero.
2. Work backward. The branch for $b$ has size $R\,C_{d+1}(b,q-b)$. Let $O$ be the sum of earlier branch sizes in increasing $b$ order. Let $T_d(a,q)$ be the sum of all branch sizes at this state.
3. Use one shift $s_d$ per stage. For $d>0$ it is the excess of the largest $T_d$ bit length over 40, clamped at zero. Save $C_d(a,q)=\lfloor T_d(a,q)/2^{s_d}\rfloor$. At stage zero keep only $(0,144)$ and use shift zero.
4. Decode backward. Form $V=O+R\,r_{\rm child}+I$, emit the low $s_d$ bits and carry $\lfloor V/2^{s_d}\rfloor$. Reject missing branches and carries at least $C_d(a,q)$. Put the final carry above the emitted chunks. Encoding reverses these steps using integer division and subset unranking.

The shifts total 2,104 bits and $C_0(0,144)=1{,}180{,}611{,}172{,}631>2^{40}$. The funded range admits exactly the first $2^{2144}$ ranks for a full slot. A partial slot has its own width. Script checks the chain relations and enforces the total work. The decoder also checks the crossing constraints, window, buckets and funded range. A Script-valid assignment can still lie outside the codebook.

### Maximum payload for this profile

**The current profile already fits the maximum of 268 whole bytes per slot.** The [independent counter](check_compact.py) starts at the root and sums over all subsets and transitions using unbounded integers and no shifts. Different transitions have different digit multiplicities, so these branches are disjoint. With the window and crossing limit, the count lies in $[2^{2144},2^{2145})$. Rounding the carries therefore costs no whole payload bit.

Removing the 32-value window raises the count to at least $2^{2145}$. Even after also removing the five-crossing cap, the count stays below $2^{2146}$. To verify this, permit every crossing from 0 to 144, since the sum is 144. At a boundary with $a$ crossings at least $\max(0,a-m_d)$ must continue to the next boundary. Applying this rule repeatedly gives the minimum remaining work and lets the counter skip impossible branches. This relaxation includes every redistribution of the extra hashes over the same 120 movable openings. Carrying 269 whole bytes would require 2,152 bits. A different nominal histogram, set of movable openings or work sum requires a new count.

## Three precommitted presentations

All leaves start with the same 120 movable openings. Hash each to its nominal distance, then use `OP_ROLL` to bring selected digests to the top for extra steps. The ordered list of step lengths is a Script constant. The witness supplies indices.

| Leaf | Depth | Control bytes | Extra selectors | Witness items | Script bytes | Strict script bytes |
|---|---:|---:|---:|---:|---:|---:|
| Grouped forward | 1 | 65 | 49 | 665 | 19,815 | 21,047 |
| Universal forward | 2 | 97 | 102 | 718 | 19,989 | 21,221 |
| Universal reversed | 3 | 129 | 102 | 718 | 19,989 | 21,221 |

The harness reserves the other depth-three leaf. The signer compares complete presentation costs, including the control paths. The evaluator uses the committed script and control block to identify the leaf and restores logical order.

### Universal schedule

Use 42 `OP_HASH256` and 60 `OP_SHA256` transfers. The signer traverses the boundaries from 99 down to 1, continuing odd-length paths first to pair adjacent hashes. A rise starts at most $m_d$ new paths. To see why 42 pairs are always available, make one vertex per crossing and join all vertices of adjacent boundaries. As in the [earlier matching argument](variable.md), greedy left-to-right matching on this layered graph is maximum.

An independent set can use only nonadjacent nonempty boundaries $S$. The maximum sum of $m_d$ on such boundaries is 60, computed by the two-term path recurrence $U_d=\max(U_{d-1},U_{d-2}+m_d)$ starting from zero. Since $S$ and its successors are disjoint,

$$
\sum_{d\in S}f_d \le \sum_{d\in S} f_{d+1}+60
\le 144-\sum_{d\in S}f_d+60.
$$

The independent set has at most 102 vertices. By the bipartite matching theorem the maximum matching has size at least $144-102=42$. A [dynamic test](winternitz/src/variable.rs) also finds the exact minimum of 42 over reachable path-count states. Any unpaired work is done in single steps.

### Grouped schedule

Use 17 runs of length one, 9 of length two, 7 of length three, 5 of length four, 4 of length five, 3 of length six and 2 each of lengths seven and eight. Those 49 runs sum to 144 hashes and use 87 hash opcodes.

The signer tries to cover the histogram of $f$ with these intervals, longest first. It prefers starts at rises and ends at falls, trying both directions to break ties. At boundary $d$ the intervals spanning both neighboring levels cancel in the difference. Thus the number of starts minus the number of available preceding ends is $f_d-f_{d+1}\le m_d$. Join intervals or use a reserved opening. Hash operations on different digests commute, so the signer can order the runs as prescribed and update the roll positions. If this greedy search misses, both universal schedules remain available.

### Weight accounting

In bottom-to-top order the witness contains 120 endpoint selectors, 120 movable openings, the extra selectors and 188 fixed selector/opening pairs. The leaf checks depth and moves everything above the movable openings to the altstack. It hashes the movable items, runs the transfers and moves the resulting digests to the altstack. It pushes all 382 endpoints. As in the [variable leaf](variable.md#tapscript-and-transaction-accounting), all pending numeric selectors must survive until consumed. Rolling a pending selector into the hashes would leave a 32-byte value where a Script number is required. Each check removes its chosen endpoint. Exactly 74 endpoints are dropped. The combined peak across both stacks is 999 items.

For the universal leaves, when $n$ endpoints remain the selector values sum to $n-1$. The sum of the maximum combined ScriptNum lengths over all rounds is 995 bytes. The reverse control block costs 32 more bytes. The cheaper presentation therefore pays at most $\lfloor(995+32)/2\rfloor=513$ selector bytes including the reverse surcharge. Every transfer index is at most 119. Budget the universal pair even when the grouped leaf is available.

| Upper weight | Compact WU | Compact-strict WU |
|---|---:|---:|
| Stripped input, witness count, script length and depth-two control item | 268 | 268 |
| 308 openings with length bytes and 308 endpoint selector length bytes | 10,472 | 10,472 |
| Endpoint selector payload and reverse surcharge | 513 | 513 |
| 102 transfer indices with length bytes | 204 | 204 |
| Universal script | 19,989 | 21,221 |
| **One input** | **31,446** | **32,678** |
| **12 inputs plus 214 WU for the transaction** | **377,566** | **392,350** |

The [planner](winternitz/src/plan.rs) rounds each transaction up to whole virtual bytes. Putting the grouped leaf first adds 32 WU to each universal input's upper budget. On the counter, grouping saves more than this cost. The **28.96555 vB/B** replay is data-dependent. Use **29.35075 vB/B** for a full standard transaction's ceiling.

## Offchain translation

The [threshold translator](winternitz/src/translate.rs) works on authenticated suffixes of the logical chains. Column $d<100$ contains $\sum_{j=0}^{d} b_j+f_{d+1}$ available keys. The final column has exactly 308. In the first 99 columns, pool the five uncertain positions after each nominal prefix. Exactly 144 of those 495 positions are present. This is the fixed-cardinality condition used to [derive the complementary keys](variable.md#from-thresholds-to-one-label-per-bit).

The sorter keeps only the prefix or suffix needed to resolve the count. At an even cutoff $k$ below the combined length it merges the even positions of one run with the odd positions of the other and vice versa. Their counts differ by at most one, so each needs at most $k/2$ positions. Compare aligned positions to finish the merge. A 16-wire base sorter uses 60 comparators. The tests exhaust all 15- and 16-wire binary inputs.

For a comparator whose final high output is known present and never used as a key, its presence alone suffices. Its high complement is unavailable. The complement of either input then requires the low complement and the opposite input. This omits all three ciphertexts for that comparator without changing which input complements are available.

Each digit is translated to seven Gray-code wires. There are seven initial intervals plus 100 changes per chain. The XOR of the seven bits equals digit parity, so the fixed sum gives the converter seal a fixed parity. The [garbled rank circuit](winternitz/src/circuit.rs) restores binary digits, recovers the crossings and runs the same integer recurrence. Several reductions affect the public circuit size.

- Merge sorted runs by digit, then by the right run first, then by rank within a run. The right run has larger physical indices, so this preserves the decreasing-index tie order without carrying all original indices through every merge.
- Rotate one candidate window per subset. Wrapped terms are masked out. The capacity and branch tables share their state indicators.
- Use signed base-four Booth digits to multiply the child carry by the radix. The child capacity check bounds each valid product. The circuit can omit high partial products that are always zero for that radix.
- Keep only gates that feed the funded output bits or validity bit. The older methods retain their original gate numbering.

The [converter](winternitz/src/converter.rs) checks the supplied node pins, sealed gate tape, validity output, recovered bits and selected SHA-256 locks. It emits one 32-byte label per bit, most-significant bit first. The low bit of each label carries its public bit value. These operational checks do not prove privacy of correlated labels or public tables.

| Public material per full slot per copy | Count | Bytes |
|---|---:|---:|
| 64-byte node pins | 38,582 | 2,469,248 |
| Comparators requiring three 32-byte rows | 399,880 | 38,388,480 |
| Digit interval rows | 40,874 | 1,307,968 |
| Input adapters and seal tag | 2,675 | 85,600 |
| AND rows | 548,481 | 17,551,392 |
| Lock pairs including validity | 2,145 | 137,280 |
| **Total** | | **59,939,968** |

Counts follow the repository's convention. Context, profile metadata, shared endpoints and serialization framing are additional. The only reused circuit data is the public topology.

## Last slot and verification

For short slots, rank successive occurrences of distance $h$ by the integer $k^{16}2^{\lceil h/2\rceil}$ for occurrence number $k$. Try each prefix with the fewest sufficient unused endpoints. The maximum chain count, depth and verification work are capped by the corresponding ordinal in the mirrored plan. Compare the full compact, earlier variable and mirrored options where they fit. A one-byte proof keeps the direct dictionary. The planner also compares the complete previous layout after transaction rounding. A strict request considers only guarded alternatives.

For 80,000 bytes, the first 298 slots cover 79,864 bytes. The remaining **136 bytes** use 177 openings and 43 unused endpoints on chains of 80 steps. The tail needs 31,968,032 public bytes. One verifier copy needs $298\cdot59{,}939{,}968+31{,}968{,}032=17{,}894{,}078{,}496$ bytes.

[Regression tests](winternitz/tests/variable.rs) compare integer and Boolean ranks, check independent reference vectors and price serialized witnesses. The [independent Python checker](check_compact.py) recomputes the codebook and the four 80,000-byte fixtures with standard-library integers. The [Core suite](winternitz/tests/regtest.rs) checks all three leaves and a packed two-block publication. See [reproduction commands and measured weights](README.md#reproduce-the-measurements).

## Why changing the inline histogram cannot reach 25 vB/B

Consider the existing inline family with a fixed roster of $n>0$ independent chains, each at most 100 SHA-256 steps long. The message is determined by the vector of distances to the funded endpoints. The same vector in another order of presentation still decodes to the same message. Count only the following minimum witness costs.

* Each endpoint consumes 33 WU for the 32-byte value and push opcode, even when omitted. Write $w(0)=33$.
* An active chain at distance $1\le d\le100$ needs another 33 WU for a raw 32-byte opening and its length, at least one comparison opcode and at least $\lceil d/2\rceil$ hash opcodes. Each `OP_HASH256` advances just one path by two steps. Thus $w(d)=67+\lceil d/2\rceil$ is a lower bound. Ignore selectors, guards, stack operations and all transaction framing.

A rate of 25 vB/B is 12.5 WU per input bit. Put $x=2^{-1/12.5}$. The sum of the weights of all possible distances on one chain satisfies

$$
Z=x^{33}+2\sum_{j=1}^{50}x^{67+j}<1.
$$

One can check the inequality with rational arithmetic by replacing $x$ with the larger $9461/10000$. For $b$ bits, select one legal presentation for each of the $2^b$ messages. Their distance vectors must be distinct. If all the presentations fit in $W$ weight units, summing over those vectors and then over the entire product space gives

$$
2^b x^W \le \sum_{\text{selected vectors }d} x^{\sum_i w(d_i)} \le Z^n < 1.
$$

Consequently $W>12.5b$, even before rounding. Convexity of $x^w$ gives the same strict inequality for average weight over uniform messages. This applies even if the histogram, work sum or selector coding is optimized. It depends on explicit endpoints and raw openings, separate unary paths and comparisons, and a fixed roster with no extra information in the selected leaf. It does not cover different commitments or verification rules. The staged designs change these premises by committing the inner setup once and checking it offchain. [Independent arithmetic](check_sealed.py)
