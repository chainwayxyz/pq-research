# Variable-composition Winternitz

The current default is [compact](compact.md). For a full standard Assert, the earlier `variable` layout uses **94,167 vB for 3,186 proof bytes**, or **29.55650 vB/B**. Use `strict` for the same full-slot code with an explicit 32-byte check on each raw opening. It costs **30.71657 vB/B**. The original `mirror` layout is still available at **31.68353 vB/B**.

The saving comes from two changes. First, a fixed total of 98 extra SHA-256 steps can move between openings. The additional assignments raise capacity by 108 bits per slot. Second, the `variable` script uses the first SHA-256 output as the 32-byte node for translation. Both signers still supply 32-byte openings. The two scripts have different acceptance rules for raw byte strings.

## What stays fixed

| Per full slot | Mirrored radix 101 | Variable or strict |
|---|---:|---:|
| Independent chains | 382 | 382 |
| SHA-256 applications per complete chain | 100 | 100 |
| Chain nodes including starts and endpoints | 38,582 | 38,582 |
| Raw 32-byte openings supplied by the signer | 308 | 308 |
| Endpoints left unused | 74 | 74 |
| SHA-256 applications in verification | 9,790 | 9,790 |
| Input bits and 32-byte active output labels | 2,016 | 2,124 |
| Public converter bytes per copy | 99,291,808 | 70,525,408 |

Let $H$ be SHA-256. A fresh random 32-byte start $s_i$ commits to $E_i=H^{100}(s_i)$. An opened chain with digit $d$ supplies $w_i=H^d(s_i)$ for $0\le d\le98$. Script checks $H^{100-d}(w_i)=E_i$. Digit 99 denotes an unused chain and supplies no opening. The normalized row used by the converter is $H(s_i),\ldots,H^{100}(s_i)$, indexed from zero. The evaluator has the suffix starting with $H(w_i)$, or just the endpoint for digit 99. Every opened chain has at least one hash left **after** normalization.

### One-time security argument and scope

Define the work at coordinate $i$ as $100-d_i$ when opened and zero otherwise. Every genuine placement spends exactly 9,790 units. From one opening the evaluator can hash forward, which can only lower a coordinate's work. A second placement of equal total work must therefore agree everywhere unless it requires a predecessor or a different path into a committed chain. Permuting equal digits, using an equivalent selector encoding or reversing the roster does not change the decoded placement.

In `variable`, hashing each raw witness item once gives a 32-byte value regardless of its length. The remainder of the check and the translation use that full-width node. An alternative raw encoding with the same first digest has the same translation. The argument assumes preimage and chain-path resistance for SHA-256 over the accepted input domain. `strict` also executes `OP_SIZE 32 OP_EQUALVERIFY` before hashing each opening. Choose it when the protocol requires a consensus check on the raw length itself.

These are the original one-time, honest-setup and hash assumptions. The node count per full slot and the hash and label widths are unchanged. The 80,000-byte layout has 11,622,830 chain nodes including the tail, compared with 12,245,662 for `mirror`. The [chain-only quantum query argument](chain-security.md) gives the same bound per full slot and a slightly smaller one for this proof length. A proof of the dense converter's security with quantum queries, the garbled STARK verifier and their composition remains open. The [direct dictionary bound](direct-lookup.md) applies only to that separate construction.

Use each master once. Bind the layout, ordered roster, proof range, copy and converter commitments before signing. A change of layout requires new funded scripts. The regtest Taproot internal key is disposable. Deployment still needs a PQ-secure authorization path that binds these commitments.

## How the extra assignments work

The nominal counts $b_d$ are the runs in [GROUPS](winternitz/src/variable.rs), in increasing order of digit, with $b_{99}=74$. Their 308 nonterminal openings use 9,692 SHA-256 steps including normalization. Reserve one opening at each nominal digit from 1 through 98. Call these 98 openings mobile. The remaining 210 have fixed distances.

For $0\le d<98$, let $f_d$ count mobile openings moving from a larger digit to $d$ or below. Set $f_{-1}=f_{98}=0$ and leave $c_{99}=74$ endpoints unused. For every $0\le d\le98$, including the final boundary, require

$$
0\le f_d\le3,\qquad
f_{d-1}\le f_d + [d>0],\qquad
\sum_{d=0}^{97} f_d=98,\qquad
c_d=b_d+f_d-f_{d-1}.
$$

The histogram $c$ determines the crossings uniquely by prefix sums. At a boundary, at most one new path can start, since that digit has one mobile opening. Each crossing adds one hash. This gives a constant work sum across many different histograms.

### How much information fits

Suppose every choice of 308 opened chains and every allocation of the 9,790 steps could be used, with each distance between 2 and 100. The number of such placements is

$$
\binom{382}{308}\,[x^{9790}]\,\left(x^2+x^3+\cdots+x^{100}\right)^{308}.
$$

Taking the floor of the base-two logarithm gives **2,192 bits**. The implemented code carries 2,124 bits, or 96.9% of this capacity. Allowing one-step openings would raise the counting bound to 2,205 bits. Neither count takes account of the cost of enforcing those assignments in Script or translating them offchain. These are bounds for this fixed roster and work sum. The [capacity test](winternitz/tests/variable.rs) computes both with exact integers.

### Why 25 double hashes always fit

Traverse the 98 boundaries in descending digit order. Continue paths of odd length first, then other active paths, starting a new path only when the required count grows. Pairing an odd path with its next step implements two adjacent steps using `OP_HASH256`.

To see the guarantee, replace each boundary by one vertex per crossing and connect every vertex to every vertex at the next boundary. There are 98 vertices. Greedily matching available vertices of the previous boundary first gives a maximum matching. A vertex at the leftmost remaining boundary has no later neighbor beyond the next boundary, so any match using that neighbor farther right can be reassigned to the left without reducing the matching size.

An independent set occupies at most 49 nonadjacent boundaries. Each such boundary has at most one more crossing than its predecessor, taking the initial predecessor count as zero. The predecessors are distinct and outside the set. Thus the independent set has at most $\lfloor(98+49)/2\rfloor=73$ vertices. By the bipartite matching theorem there are at least 25 disjoint pairs. The script uses exactly 25 double hashes and 48 single hashes. The [dynamic test](winternitz/src/variable.rs) also checks the worst pairing count over all reachable path-count states.

## Ranking and offchain translation

For a digit with $n$ positions left before the nominal group, incoming count $a=f_{d-1}$ and next count $b=f_d$, there are $R=\binom{n-a}{b_d+b-a}$ subsets. Their zero-based colex rank is $I=\sum_{k=1}^{c_d}\binom{j_k}{k}$ for increasing zero-based pool positions $j_k$.

[The integer codec](winternitz/src/variable.rs) counts suffixes backwards in states consisting of the incoming count and the number of crossings left. A branch has size $R$ times the child capacity. Its offset $O$ is the sum of earlier branch sizes. For each noninitial stage, choose a single shift $s$ that fits the largest state capacity in 36 bits. Round each capacity down to a whole number of buckets of size $2^s$. The initial stage has shift zero.

On decoding, compute $V=O+R\cdot C_{child}+I$. Emit its low $s$ bits, carry $V\mathbin{\mathrm{div}}2^s$ and reject a carry outside the saved capacity. Concatenate the initial carry above the emitted chunks. Encoding runs this recurrence in reverse. The retained code has 2,079 chunk bits and initial capacity 36,778,854,751,933, enough for $2^{2124}$ ranks. The funded rank must be below $2^{\text{slot bits}}$. Script checks the chain relations and work sum. The decoder enforces the crossing limits, retained buckets and funded range. As with the earlier dense method, some Script-valid assignments lie outside the funded codebook.

For threshold $d$, exactly $\sum_{j\le d} b_j+f_d$ normalized suffixes contain node $d$. [Threshold translation](winternitz/src/translate.rs) sorts each column and pools just the three uncertain positions at each of the 98 variable boundaries. Exactly 98 of these 294 positions are active. The existing fixed-cardinality complement construction then releases the selected digit-bit labels.

To sort a column with $k-g$ to $k$ active keys, take the side with fewer possible members, using the dual comparison for absent keys when necessary. Sort the halves separately, keeping at most $k$ candidate wires per half. During an odd-even merge the two even-indexed runs together contain at most $\lfloor k/2\rfloor+1$ active keys and the odd-indexed runs at most $\lfloor k/2\rfloor$. This bounds the work recursively.

Pair the first $k$ positions of the halves in opposite order. Since there are at most $k$ active keys, the two active runs cannot overlap. Every AND is inactive. The ORs contain one gap of at most $g$ missing keys between a prefix and a suffix. If $g>0$, each residue class modulo $g$ has at most one gap entry. A single pass moves these to the last $g$ positions, which are then sorted. Here $g$ is either three or zero. A column whose range straddles the midpoint can use the ordinary selection network instead.

### From thresholds to one label per bit

At a comparator, let $a,b$ denote availability of the two incoming keys. The forward rows give the high key for $a\lor b$ and the low key for $a\land b$. The terminal complements are determined by the sorted counts. For two sorted halves with $t$ active keys in total, an absent key at zero-based position $i$ in one half corresponds to an active key at $t-1-i$ in the other half, with constant cases handled separately. The reverse rows propagate the complements. For example, the complement of $a$ is available when the high output is absent, or when the low output is absent and $b$ is present.

Both profiles use reflected Gray digits $G(d)=d\oplus\lfloor d/2\rfloor$ inside the converter. A row covering a constant interval $[l,h]$ of one Gray bit needs the positive key at $h$ and, if $l>0$, the complementary key at $l-1$. The two conditions hold exactly when $l\le d\le h$. Every digit therefore selects one row per bit. From 0 through 99 there are seven initial intervals and 99 single-bit changes, giving **106 rows per chain**. This is the minimum for any injective seven-bit digit code using constant intervals.

The XOR of the Gray bits is $d\bmod 2$. The digit sum is fixed, including the 74 omission symbols, so every funded placement has the same parity. The seal can use a single parity just as in the original mirrored layout. The [garbled circuit](winternitz/src/circuit.rs) restores binary digits with free XORs, recovers crossing counts from sorted boundaries, recomputes subset ranks and runs the same carry recurrence. The [converter](winternitz/src/converter.rs) authenticates the sealed gate tape, checks the validity output and checks every selected label against its SHA-256 lock. It exports labels most-significant bit first.

As in the original dense converter, the low bit of each 32-byte output label carries its public bit value. The other 255 bits come from the output hash. This reasoning describes which keys the prescribed operations release for an honest signature. A quantum security proof must additionally bound information obtainable from all public rows and correlated wire labels.

| Full public converter material | Mirror count | Variable count | Mirror B | Variable or strict B |
|---|---:|---:|---:|---:|
| Node pins, 64 B each | 38,582 | 38,200 | 2,469,248 | 2,444,800 |
| Threshold comparators, three 32 B rows each | 470,280 | 422,610 | 45,146,880 | 40,570,560 |
| Digit interval rows | 77,928 | 40,492 | 2,493,696 | 1,295,744 |
| Input adapters and seal tag | 2,675 | 2,675 | 85,600 | 85,600 |
| AND rows | 1,530,228 | 812,272 | 48,967,296 | 25,992,704 |
| Lock pairs for proof bits and validity | 2,017 | 2,125 | 129,088 | 136,000 |
| **Total per full slot per copy** | | | **99,291,808** | **70,525,408** |

The count uses the repository's public-material convention. Context, profile metadata, shared endpoints and serialization framing are additional. Only the public Boolean gate topology is cached. Each setup generates new one-time chains, masks, labels and tables.

## Tapscript and transaction accounting

The [witness](winternitz/src/codec.rs) has 689 items in bottom-to-top order. It holds 98 endpoint selectors, 98 mobile openings, 73 shift selectors, then 210 fixed selector/opening pairs. The [leaf](winternitz/src/script.rs) checks depth, moves the last 493 items to the altstack, hashes the mobile openings their nominal distances, then applies the 73 extra operations to selected digests. It puts these digests on the altstack and pushes the 382 endpoints.

For each mobile check, `OP_DEPTH OP_1SUB OP_ROLL` retrieves a pending selector from the bottom. A second `OP_ROLL` removes the chosen endpoint and the script compares it with the next digest. All 98 pending selectors must survive until used as numbers. A shift into them would replace a required selector with a 32-byte value, which cannot be a Script number for `OP_ROLL`. The other 210 openings consume distinct remaining endpoints. Script drops exactly 74 unused endpoints. The peak across both stacks is 999 items including the temporary depth item.

The signer computes both roster orientations using the same logical chain order. With $n$ endpoints left, paired selector values sum to $n-1$. Writing $l$ for minimal ScriptNum byte length, the sum over rounds of $\max_x(l(x)+l(n-1-x))$ is 995 bytes. The reverse control block costs an additional 32 bytes. Choosing the cheaper presentation caps selector payload plus that surcharge at $\lfloor(995+32)/2\rfloor=513$ bytes.

| Per-input budget | Variable WU | Strict WU |
|---|---:|---:|
| Stripped input, witness count, script length, base control block | 236 | 236 |
| 308 raw openings with length bytes and 308 selector length bytes | 10,472 | 10,472 |
| Endpoint selector payload including any orientation surcharge | 513 | 513 |
| 73 shift selectors including length bytes | 146 | 146 |
| Script | 20,004 | 21,236 |
| **Input** | **31,371** | **32,603** |
| **12 inputs plus 214 WU of transaction overhead** | **376,666** | **391,450** |

The [planner](winternitz/src/plan.rs) divides weight by four and rounds each transaction up separately. Both layouts fit 12 full slots under the 400,000 WU standard limit. Each slot is 265½ bytes. The byte stream continues across half-byte boundaries without padding.

### Final slot

The planner tries shorter fixed compositions, a full variable slot and the original roster where it has sufficient capacity. It caps the number of chains, maximum chain depth and verification hashes at those of the corresponding slot in the original plan. This works because each earlier full slot covers 108 more bits, so the new stream always has at most as many slots. A one-byte proof keeps the original direct dictionary.

To order candidate occurrences, the planner balances hash opcodes against histogram multiplicity at 16 WU per bit. The $k$-th copy of distance $d$ costs $h=\lceil(d+1)/2\rceil$ opcodes. Sorting by the integer $k^{16}2^h$ avoids floating-point decisions. For each prefix, it chooses the smallest sufficient number of unused endpoints and prices the serialized input. This is a search within one family. The strict planner also compares the original guarded layout for the whole proof.

For 80,000 bytes, 301 full slots cover 639,324 bits. The last 676 bits use 118 openings and 26 omitted endpoints, with 15,430,528 public converter bytes. One copy needs **21,243,578,336 public bytes**, down from 31,502,961,760 for the earlier layout. See the [reproduction commands and measured replays](README.md#reproduce-the-measurements).
