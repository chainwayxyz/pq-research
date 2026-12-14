# Direct lookup for a staged release

`--method sealed-direct` publishes **one 32-byte opening per 13 proof bits**. The receiver recovers independently keyed Lamport labels with no garbled rank decoder. The [staged release](sealed.md) still authenticates the exact, previously confirmed packet using a strict Winternitz signature over a SHA-512 digest. The inner code uses a fresh pair of secrets per input bit. This is a separate experiment from both `sealed` (inner Winternitz chains) and `compact-strict` (every chain checked in Script).

| Proof bytes | Openings | Publication tx | Upper vB | vB/B | Public tables with one copy |
|---:|---:|---:|---:|---:|---:|
| 268 | 165 | 3 | 5,215 | 19.45896 | 49,978,368 B |
| 3,216 | 1,980 | 3 | 19,819 | 6.16262 | 601,236,096 B |
| 65,104 | 40,064 | 6 | 326,695 | 5.01805 | 12,171,763,712 B |
| 80,000 | 49,231 | 6 | **400,455** | **5.00569** | **14,956,508,416 B** |
| 81,920 | 50,413 | 7 | 410,113 | 5.00626 | 15,315,569,984 B |

The 80,000-byte budget includes the entire proof-dependent commitment (964 WU), four carrier spends (1,586,173 WU) and the release (up to 14,677 WU). Round each transaction separately. As in the other measurements, initial funding, settlement and production authorization are separate. Short inputs can exceed 25 vB/B. Use `size` for the exact requested length. The planner explicitly reports any fallback to `compact-strict`.

Bitcoin Core 32.1 confirmed an eight-input P2WSH release for the 268-byte counter. The publication took 20,854 WU and 5,214 vB (19.45522 vB/B) and all 2,144 labels authenticated.

The optional single-input Taproot comparison reduces the release ceiling by 1,271 vB. With that setting, Bitcoin Core 32.1 confirmed the 268-byte counter in 15,775 WU and 3,944 vB and the 3,216-byte counter in 74,190 WU and 18,548 vB. Both runs authenticated every label and recovered every proof byte.

## How a single opening yields 13 labels

1. Generate independent uniform 32-byte master keys $X_{i,0}$ and $X_{i,1}$ for each bit position $i$. Use a fresh random 32-byte context. Each output label is the first 32 bytes of a domain-separated SHA-512 hash of the context, position, choice, verifier copy and master key. Publish SHA-256 of each label. Each revealed label has all 256 bits available for authentication.
2. Divide the bit stream into 13-bit symbols, using the exact residual width for the final symbol. For any contiguous subtree of width $w$ and any $w$-bit value $v$, its opening is the XOR of the master keys selected by those bits. Split the interval into a left child of width $\lfloor w/2\rfloor$ and a right child holding the remainder. If the child openings are $A$ and $B$, the parent opening is $T=A\oplus B$.
3. For every possible value at every internal node publish one 32-byte row $A\oplus F(T)$. The first 32 bytes of SHA-512 under a separate row domain, context, starting position and width define $F$. For root rows, also publish the next four digest bytes as a lookup tag. Leaves contain only the two label locks. Commit the table hashes in proof order **before funding**.
4. To sign a proof once, emit the root opening for each symbol, in order. The encrypted packet contains no original bytes, indices, masks or labels. Consume the master keys and follow the same confirm-before-release sequence as `sealed`.
5. Verify the signed digest, decrypt, and for each root find **all** rows with a matching tag. For each candidate, unmask its left opening and XOR with its parent to obtain the right. Recurse using the two substrings of the candidate value. At every leaf derive the label and check its SHA-256 lock for the claimed bit. Require exactly one fully authenticated value. Tags accelerate the search and collisions are allowed. Assemble the bits and labels in increasing position order, most significant bit first.

The [dictionary](winternitz/src/sealed/lookup.rs) writes child tables before parent rows and appends the root tags. The [receiver](winternitz/src/replay/sealed/lookup.rs) authenticates contiguous blocks of 128 symbols, including the last partial block. Each block is byte aligned. The setup digest binds the domain, context, bit length, symbol and block widths and ordered SHA-512 block digests. The pre-funded release commits that digest.

For one copy, a subtree costs $C(1)=64$ and $C(w)=C(\lfloor w/2\rfloor)+C(\lceil w/2\rceil)+32\cdot 2^w$ bytes. Add $4\cdot 2^w$ tag bytes per root for $w>1$. One full symbol costs 303,808 bytes. At 80,000 bytes there are 49,230 full symbols and one 10-bit symbol. Further copies can share all rows and tags, with two new 32-byte locks per bit per copy. The CLI prices those copies. The replay generates one copy. Add 32 bytes for the context and 64 bytes per block for the digest list when distributing the setup. Thirteen bits keeps the 80,000-byte tables smaller than the 17,894,078,496 bytes of the dense compact converter. Fourteen bits per symbol would cost 27,483,989,312 bytes.

## One-time component argument

Assume honest setup and independent random oracles for SHA-256, SHA-512 and SHAKE256. Use disjoint domains for lookup, labels, manifests, release digests and the encryption stream. Each symbol allows **one adaptive classical choice**, shared by all verifier copies. Give the evaluator even the selected master keys and intermediate openings. Consider a different accepted message or raw opening, a label for an unsigned position or an opposite label. Count one final claim in the query budget, with the claimed value supplied for verification. This comparison includes the public dictionary. It excludes the enclosing garbled verifier, malicious setup, the transport and the funding transaction.

Let $D=2^{256}$, $N$ count the release chains and the pad key and pin, $L$ count both label locks for every wire and copy, and $U=2^{13}$. Let $M=N+L+U$. For each internal node $j$ of width $w_j$ count all pairs of possible row keys. Define

$$
A=\binom{N+2L}{2}+\sum_j\binom{2^{w_j}}{2}.
$$

A conservative [query hybrid](chain-security.md) gives the following component estimate for $q$ queries.

$$
\Pr[\mathrm{win}]\le\min\left(1,\frac{A+16q^2 M}{D}\right).
$$

- Sample the chain vertices, labels and lock digests independently. Charge their accidental aliases to the first term in $A$. Two different words at a given node have equal XORs with probability $1/D$ because their difference includes a fresh independent master key. Charge these coincidences to the second term. Keep the no-alias event in the success projection, without conditioning on it. Colliding four-byte tags require no assumption.
- Sample each ciphertext row and tag independently. Program the SHA-512 pad output at its secret parent key so the row decodes to the chosen left key and the published tag. Program the label outputs and their SHA-256 locks as well. Absent aliases these are the real distributions. In a reference experiment activate those replies only as their secrets are revealed. On a signed interval the unique active value at each node is the selected substring. Every different value contains at least one undisclosed independent key. In the reference transcript the inactive XOR is uniform even given the selected keys, public masks and all selected labels. Each lookup query specifies its own context, interval and domain. At most $U$ inactive row inputs are possible there, or one hidden key at a label address. Untagged SHA-256 queries can target at most $N+L$ hidden inputs. The squared query mass on differing addresses is at most $M/D$ in expectation. The hybrid costs at most $2q\sqrt{M/D}$ in norm.
- For unprogrammed SHA-256 queries, avoid the sampled chain vertices and label lock digests. For unprogrammed label queries, avoid the prescribed label for that address as a 32-byte prefix. The independent marking argument in the [chain comparison](chain-security.md) costs at most another $2q\sqrt{M/D}$. Successful new chain paths, alternate label preimages and inactive labels are now excluded. Even a new token for the same decoded value would have to change a child key somewhere, since every parent is the XOR of its children. It must therefore change at least one leaf key and still produce the same locked label. The avoiding experiment excludes that event. Squaring the sum of the two norm bounds gives the stated term.

For 80,000 bytes and one copy, $N=3{,}234$, $L=1{,}280{,}000$, $M=1{,}291{,}426$ and $A=4{,}937{,}277{,}462{,}829$. At $q=2^{100}+9{,}790$ the component estimate is $2.87\times10^{-10}$. The mirrored chain-only estimate at the same length is $2.72\times10^{-9}$. The planner compares the one-copy target count to the corresponding mirrored node count. Recalculate $L$ for more copies or concurrent deployments. The extra setup and digest binding assumptions and the [release limitations](sealed.md#what-the-security-comparison-covers) still apply. These estimates are conditional research arguments. They do not constitute a post-quantum reduction for a complete bridge.

**Never sign twice with a master.** Combining different disclosures can reveal more leaf keys. Exposing both choices during setup audits or cut-and-choose is also outside this model. The receiver must check the data and every lock before accepting. A signer who controls its own release key can authorize an unusable packet. A release spend alone cannot establish a valid proof.

## Reproduce

```sh
python3 encoding/check_sealed.py
cargo run --release --locked -- size 268 3216 65104 80000 --method sealed-direct --details
out=$(mktemp -d)
python3 -c 'import sys; sys.stdout.buffer.write((bytes(range(256))*313)[:80000])' > "$out/proof"
cargo run --release --locked -- replay "$out/proof" --bin-dir "$CORE_BIN" \
    --method sealed-direct --recover-to "$out/decoded" --labels-to "$out/labels"
cmp "$out/proof" "$out/decoded"
wc -c "$out/labels"
```

All direct replays require every table, even without `--labels-to`. Allow at least 17 GB of free temporary space for the 80,000-byte example. A successful replay authenticates all 640,000 labels and writes 20,480,000 bytes when requested. The logical bit is determined by its lock. The label's last bit is random.
