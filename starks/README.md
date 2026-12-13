# Small PQ STARKs for Bitcoin Rollup proofs

This track studies the smallest complete serialized proof for a rollup inscription. The encoding input is the length of that proof file in bytes. The garbled verifier consumes the bytes in order across all Assert transactions.

| Proof or sizing example | Serialized proof bytes | Variable-composition Asserts | Signer upper budget |
|---|---:|---:|---:|
| SmallWood PACS with BCS, four squarings | 19,008 | 6 | 562,160 vB |
| Zheng recursive IVC, three wraps of the loop benchmark | 63,131 | 20 | 1,866,259 vB |
| GOAT / Ziren, four recursion layers over Ethereum block 26,206,588 | 79,219 | 25 | 2,341,801 vB |
| Decimal 80 kB sizing example | 80,000 | 26 | 2,364,921 vB |

SmallWood gives a bounded arithmetic example. Zheng reports the full wrapped envelope and describes its recursive composition assumptions in a classical random-oracle model. GOAT obtains its final proof size with narrow recursion and its choices of Merkle cap, folding, rate and grinding. The authors identify an open composed soundness reduction and discuss the quantum collision scale of their 200-bit digest. These examples have different security and computation claims. [SmallWood](https://cic.iacr.org/p/3/2/14/pdf) · [BCS in the quantum random-oracle model](https://eprint.iacr.org/2019/834) · [Zheng wrap measurements](https://github.com/cyberia-to/zheng/blob/f35e13bfab145e2208f7e69c1ffabbc99c6d0346/audit/wrap-fastverify-2026-10.md) · [Zheng soundness ledger](https://github.com/cyberia-to/zheng/blob/f35e13bfab145e2208f7e69c1ffabbc99c6d0346/specs/soundness.md) · [GOAT §§4–6](https://eprint.iacr.org/2026/2877)

The rate estimate for a new proof is its serialized length times **94,167 / 3,186 vB**. For the finite transaction budget, pass the exact length to the Rust calculator. [Encoding research](../encoding/README.md)

```sh
cargo run --release --locked -- size 19008 63131 79219 80000
```
