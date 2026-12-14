# Direct lookup for a staged release

`--method sealed-direct` publishes **three 32-byte openings per five proof bytes**. The receiver recovers independently keyed Lamport labels with no garbled rank decoder. The [staged release](sealed.md) still authenticates the exact, previously confirmed packet using a strict Winternitz signature over a SHA-512 digest. The inner code uses a fresh pair of secrets per input bit. This is a separate experiment from both `sealed` (inner Winternitz chains) and `compact-strict` (every chain checked in Script).

| Proof bytes | Openings | Publication tx | Upper vB | vB/B | Public tables with one copy |
|---:|---:|---:|---:|---:|---:|
| 268 | 161 | 3 | 5,183 | 19.33955 | 59,141,120 B |
| 3,216 | 1,930 | 3 | 19,417 | 6.03762 | 714,080,000 B |
| 65,104 | 39,063 | 6 | 318,641 | 4.89434 | 14,459,257,344 B |
| 80,000 | 48,000 | 6 | **390,550** | **4.881875** | **17,768,448,000 B** |
| 81,920 | 49,152 | 6 | 399,819 | 4.88060 | 18,194,890,752 B |

The 80,000-byte budget includes the entire proof-dependent commitment (964 WU), four carrier spends (1,546,553 WU) and the release (up to 14,677 WU). Round each transaction separately. As in the other measurements, initial funding, settlement and production authorization are separate. Short inputs can exceed 25 vB/B. Use `size` for the exact requested length. The planner explicitly reports any fallback to `compact-strict`.

Every 40-bit group has three contiguous symbols of widths 14, 13 and 13. The 80,000-byte packet contains 48,000 openings occupying 1,536,000 bytes. The first three carrier transactions use 400,000 WU each and the last uses 346,553 WU. The optional single-input Taproot comparison reduces the release ceiling by 1,271 vB.

## How a single opening yields up to 14 labels

1. Generate independent uniform 32-byte master keys $X_{i,0}$ and $X_{i,1}$ for each bit position $i$. Use a fresh random 32-byte context. Each output label is the first 32 bytes of a domain-separated SHA-512 hash of the context, position, choice, verifier copy and master key. Publish SHA-256 of each label. Each revealed label has all 256 bits available for authentication.
2. Split every five bytes into 14, 13 and 13 bits in that order. Split a final one to four bytes into (8), (8, 8), (12, 12) or (11, 11, 10) bits. Each tail uses the fewest possible openings at width at most 14, balancing the widths to keep the tables small. For any contiguous subtree of width $w$ and any $w$-bit value $v$, its opening is the XOR of the master keys selected by those bits. Split the interval into a left child of width $\lfloor w/2\rfloor$ and a right child holding the remainder. If the child openings are $A$ and $B$, the parent opening is $T=A\oplus B$.
3. For every possible value at every internal node publish one 32-byte row $A\oplus F(T)$. The first 32 bytes of SHA-512 under a separate row domain, context, starting position and width define $F$. For root rows, also publish the next digest byte as a lookup tag. Leaves contain only the two label locks. Commit the table hashes in proof order **before funding**.
4. To sign a proof once, emit the root opening for each symbol, in order. The encrypted packet contains no original bytes, indices, masks or labels. Consume the master keys and follow the same confirm-before-release sequence as `sealed`.
5. Verify the signed digest, decrypt, and for each root find **all** rows with a matching tag. For each candidate, unmask its left opening and XOR with its parent to obtain the right. Recurse using the two substrings of the candidate value. At every leaf derive the label and check its SHA-256 lock for the claimed bit. Require exactly one fully authenticated value. Tags accelerate the search and collisions are allowed. Assemble the bits and labels in increasing position order, most significant bit first.

The [dictionary](winternitz/src/sealed/lookup.rs) writes child tables before parent rows and appends the root tags. The [receiver](winternitz/src/replay/sealed/lookup.rs) authenticates contiguous blocks of 96 symbols (160 proof bytes), including the last partial block. Each block is byte aligned. The setup digest binds the domain, context, bit length, symbol and block widths, a SHA-512 digest of the ordered pairs of output locks, and the ordered SHA-512 block digests. The pre-funded release commits that digest.

For one copy, a subtree costs $C(1)=64$ and $C(w)=C(\lfloor w/2\rfloor)+C(\lceil w/2\rceil)+32\cdot 2^w$ bytes. Add $2^w$ tag bytes per root for $w>1$. A 13-bit symbol costs 279,232 bytes and a 14-bit symbol costs 552,064. A five-byte group therefore costs 1,110,528 bytes. With one copy this uses less space than the 17,894,078,496-byte compact converter for 80,000 proof bytes. Using 14 bits everywhere would require 25,237,054,736 bytes. Further copies can share all rows and tags, with two new 32-byte locks per bit per copy. The CLI prices those copies. The replay generates one copy. Add 32 bytes for the context and 64 bytes per block for the digest list when distributing the setup. The lock digest can be recomputed from the tables.

The [Python reference](check_sealed.py) constructs the complete dictionary for the hexadecimal input `ac73919a75` with public test keys. The Rust test checks the SHA-256 digests of the table, the 96-byte opening packet and the 40 recovered labels against it.

## One-time component argument

Assume honest setup and independent random oracles for SHA-256, SHA-512 and SHAKE256. Use disjoint domains for lookup, labels, manifests, release digests and the encryption stream. Each symbol allows **one adaptive classical choice**, shared by all verifier copies. Give the evaluator even the selected master keys and intermediate openings. Consider a different accepted message or raw opening, a label for an unsigned position or an opposite label. Count one final claim in the query budget, with the claimed value supplied for verification. This comparison includes the public dictionary. It excludes the enclosing garbled verifier, malicious setup, the transport and the funding transaction.

Let $D=2^{256}$, $N$ count the release chains and the pad key and pin, $L$ count both label locks for every wire and copy, and $U=2^{14}$. Let $M=N+L+U$. For each internal node $j$ of width $w_j$ count all pairs of possible row keys. Define

$$
A=\binom{N+2L}{2}+\sum_j\binom{2^{w_j}}{2}.
$$

A conservative [query hybrid](chain-security.md) gives the following component estimate for $q$ queries.

$$
\Pr[\mathrm{win}]\le\min\left(1,\frac{A+16q^2 M}{D}\right).
$$

- Sample the chain vertices, labels and lock digests independently. Charge their accidental aliases to the first term in $A$. Two different words at a given node have equal XORs with probability $1/D$ because their difference includes a fresh independent master key. Charge these coincidences to the second term. Keep the no-alias event in the success projection, without conditioning on it. Colliding one-byte tags require no assumption.
- Sample each ciphertext row and tag independently. Program the SHA-512 pad output at its secret parent key so the row decodes to the chosen left key and the published tag. Program the label outputs and their SHA-256 locks as well. Absent aliases these are the real distributions. In a reference experiment activate those replies only as their secrets are revealed. On a signed interval the unique active value at each node is the selected substring. Every different value contains at least one undisclosed independent key. In the reference transcript the inactive XOR is uniform even given the selected keys, public masks and all selected labels. Each lookup query specifies its own context, interval and domain. At most $U$ inactive row inputs are possible there, or one hidden key at a label address. Untagged SHA-256 queries can target at most $N+L$ hidden inputs. The squared query mass on differing addresses is at most $M/D$ in expectation. The hybrid costs at most $2q\sqrt{M/D}$ in norm.
- For unprogrammed SHA-256 queries, avoid the sampled chain vertices and label lock digests. For unprogrammed label queries, avoid the prescribed label for that address as a 32-byte prefix. The independent marking argument in the [chain comparison](chain-security.md) costs at most another $2q\sqrt{M/D}$. Successful new chain paths, alternate label preimages and inactive labels are now excluded. Even a new token for the same decoded value would have to change a child key somewhere, since every parent is the XOR of its children. It must therefore change at least one leaf key and still produce the same locked label. The avoiding experiment excludes that event. Squaring the sum of the two norm bounds gives the stated term.

For 80,000 bytes and one copy, $N=3{,}234$, $L=1{,}280{,}000$, $M=1{,}299{,}618$ and $A=6{,}506{,}643{,}819{,}761$. At $q=2^{100}+9{,}790$ the component estimate is $2.89\times10^{-10}$. The mirrored chain-only estimate at the same length is $2.72\times10^{-9}$. The planner compares the one-copy target count to the corresponding mirrored node count. Recalculate $L$ for more copies or concurrent deployments. The extra setup and digest binding assumptions and the [release limitations](sealed.md#what-the-security-comparison-covers) still apply. These estimates are conditional research arguments. They do not constitute a post-quantum reduction for a complete bridge.

**Never sign twice with a master.** Combining different disclosures can reveal more leaf keys. Exposing both choices during setup audits or cut-and-choose is also outside this model. The receiver must check the data and every lock before accepting. A signer who controls its own release key can authorize an unusable packet. A release spend alone cannot establish a valid proof.

## Reproduce

```sh
python3 encoding/check_sealed.py
cargo run --release --locked -- size 268 3216 65104 80000 --method sealed-direct --details
out=$(mktemp -d)
python3 -c 'import sys; sys.stdout.buffer.write((bytes(range(256))*313)[:80000])' > "$out/proof"
cargo run --release --locked -- replay "$out/proof" --bin-dir "$CORE_BIN" \
    --method sealed-direct --recover-to "$out/decoded" --labels-to "$out/labels" \
    --receipt-to "$out/receipt"
cmp "$out/proof" "$out/decoded"
wc -c "$out/labels"
```

All direct replays require every table, even without `--labels-to`. Allow at least 20 GB of free temporary space for the 80,000-byte example. A successful replay authenticates all 640,000 labels and writes 20,480,000 bytes when requested. The logical bit is determined by its lock. The label's last bit is random.

## Check a portable receipt

Use the [independent Python verifier](verify_receipt.py) with Python 3.9 or newer. No Bitcoin node, Rust dependencies or full public tables are needed to check a saved receipt. To create one, run the preceding command with the P2WSH release and a new directory for `--receipt-to`.

```sh
python3 encoding/verify_receipt.py "$out/receipt" --labels-to "$out/independent"
cmp "$out/independent" "$out/labels"
cmp "$out/receipt/proof.bin" "$out/proof"
```

The receipt contains consecutive raw regtest blocks from setup through settlement. The checker verifies their links, regtest work, transaction and witness Merkle commitments, funding outpoints, carrier scripts and Taproot tweaks, the eight release scripts with the signed 512-bit digest, and the first label spend. It computes each transaction's weight from stripped and full serialization and rounds up individually. Only the blocks between setup and settlement count toward the publication cost.

The decoder exports its recovered bytes as `proof.bin`, the public context, table digests and a checksum of the active labels as `manifest.json`, and a selection of public dictionary data as `paths.bin`. Visit each symbol tree in preorder. An internal node contributes the selected row, a leaf contributes the opposite lock. The checker uses each decrypted opening to reconstruct the selected leaf keys and labels, then orders the two locks using the claimed proof bit. The committed digest of all lock pairs authenticates the labels and those choices. Each record is 32 bytes. The 80,000-byte case uses $32(2\cdot640{,}000-48{,}000)=39{,}424{,}000$ bytes of paths. No extra receipt data is published on Bitcoin.

Use `--expect-tip HASH` with a separately recorded final block hash to check a specific transcript. Regtest blocks are easy to replace. Without a pin the verifier checks only internal consistency. The Rust replay uses the full dictionary to discover the proof and check that there is exactly one decoding. The receipt checks the selected outputs against the funded lock digest. It cannot certify unused rows or honest setup, prove that a particular node produced the blocks or substitute for Bitcoin consensus validation. The example uses synthetic input and tests only one label spend.
