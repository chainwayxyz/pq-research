"""Check a sealed-direct replay receipt with Python's standard library.

Recompute transaction weights, the released digest, and every selected label.
This checks a self-contained regtest transcript, not Bitcoin consensus, unseen
dictionary entries, key generation, or the validity of the proof itself.
"""
import argparse
import hashlib
import json
from dataclasses import dataclass
from math import comb
from pathlib import Path

DIRECT = b"pq-research/sealed-direct/v3"
SEALED = b"pq-research/sealed/v4"
PAGE = 397_285


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).digest()


def double(data):
    return sha(sha(data))


def big(n):
    return n.to_bytes(8, "big")


def compact(n):
    if n < 253:
        return bytes([n])
    if n < 2**16:
        return b"\xfd" + n.to_bytes(2, "little")
    if n < 2**32:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def read(self, size):
        end = self.pos + size
        check(end <= len(self.data), "truncated data")
        self.pos, start = end, self.pos
        return self.data[start:end]

    def number(self, size):
        return int.from_bytes(self.read(size), "little")

    def size(self):
        tag = self.number(1)
        if tag < 253:
            return tag
        n = self.number(2 << (tag - 253))
        check(compact(n)[0] == tag, "non-minimal CompactSize")
        return n

    def item(self):
        return self.read(self.size())

    def done(self):
        check(self.pos == len(self.data), "unexpected trailing data")


@dataclass
class Tx:
    txid: bytes
    wtxid: bytes
    prev: list
    outputs: list
    witnesses: list
    weight: int

    @property
    def vbytes(self):
        return (self.weight + 3) // 4


def transaction(reader):
    start = reader.pos
    version = reader.read(4)
    check(reader.read(2) == b"\x00\x01", "expected witness serialization")
    base = reader.pos
    prev = []
    for _ in range(reader.size()):
        prev.append((reader.read(32), reader.number(4)))
        reader.item()  # scriptSig
        reader.read(4)  # sequence
    outputs = [(reader.number(8), reader.item()) for _ in range(reader.size())]
    stripped = version + reader.data[base:reader.pos]
    witnesses = [[reader.item() for _ in range(reader.size())] for _ in prev]
    stripped += reader.read(4)
    full = reader.data[start:reader.pos]
    return Tx(double(stripped), double(full), prev, outputs, witnesses,
              3 * len(stripped) + len(full))


def merkle(level):
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [double(a + b) for a, b in zip(level[::2], level[1::2])]
    return level[0]


def blocks(directory, expected_tip):
    previous = None
    files = sorted(directory.glob("*.block"))
    check(len(files) >= 5, "missing blocks")
    for i, path in enumerate(files):
        check(path.name == f"{i:04}.block", "block sequence")
        reader = Reader(path.read_bytes())
        header = reader.read(80)
        check(previous is None or header[4:36] == previous, "previous block hash")
        previous = double(header)
        check(header[72:76] == bytes.fromhex("ffff7f20") and
              int.from_bytes(previous, "little") <= (0x7FFFFF << 232), "regtest work")
        txs = [transaction(reader) for _ in range(reader.size())]
        reader.done()
        check(len(txs) >= 2 and merkle([t.txid for t in txs]) == header[36:68], "block Merkle root")
        coinbase = txs[0]
        check(coinbase.prev == [(bytes(32), 0xFFFFFFFF)], "coinbase outpoint")
        ((reserved,),) = coinbase.witnesses
        commitments = [s[6:38] for _, s in coinbase.outputs if s.startswith(bytes.fromhex("6a24aa21a9ed"))]
        root = merkle([bytes(32)] + [t.wtxid for t in txs[1:]])
        check(len(reserved) == 32 and commitments and
              double(root + reserved) == commitments[-1], "witness commitment")
        yield txs[1:]
    tip = previous[::-1].hex()
    check(expected_tip is None or tip == expected_tip, "incorrect final block hash")
    print(f"Regtest tip {tip}")


def tagged(tag, data):
    return sha(sha(tag) * 2 + data)


def page_output(script):
    # Public BIP341 single-leaf tweak for the fixed NUMS internal key.
    p = 2**256 - 2**32 - 977
    g = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
         0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
    internal = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
    x = int.from_bytes(internal, "big")
    y = pow(x**3 + 7, (p + 1) // 4, p)
    point = (x, p - y if y % 2 else y)

    def add(a, b):
        x1, y1 = a
        x2, y2 = b
        num, den = (3 * x1**2, 2 * y1) if a == b else (y2 - y1, x2 - x1)
        slope = num * pow(den, -1, p) % p
        x3 = (slope**2 - x1 - x2) % p
        return x3, (slope * (x1 - x3) - y1) % p

    leaf = tagged(b"TapLeaf", b"\xc0" + compact(len(script)) + script)
    tweak = int.from_bytes(tagged(b"TapTweak", internal + leaf), "big")
    check(tweak < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141, "tweak range")
    while tweak:
        if tweak & 1:
            point = add(point, g)
        g = add(g, g)
        tweak >>= 1
    return b"\x51\x20" + point[0].to_bytes(32, "big"), bytes([0xC0 + point[1] % 2]) + internal


def ciphertext(parent, carriers, length):
    count = (length + PAGE - 1) // PAGE
    check(count == len(parent.outputs) == len(carriers), "page count")
    pages = [None] * count
    for tx in carriers:
        ((txid, i),) = tx.prev
        check(txid == parent.txid and i < count and pages[i] is None, "incorrect page outpoint")
        ((script, control),) = tx.witnesses
        check(page_output(script) == (parent.outputs[i][1], control), "carrier commitment")
        reader = Reader(script)
        check(reader.read(2) == b"\x00\x63", "carrier prefix")
        size = min(PAGE, length - PAGE * i)
        page = bytearray()
        while len(page) < size:
            n = min(520, size - len(page))
            push = (b"\x4d" + n.to_bytes(2, "little") if n > 255 else
                    bytes([0x4C, n]) if n > 75 else bytes([n]))
            check(reader.read(len(push)) == push, "carrier push")
            page.extend(reader.read(n))
        check(reader.read(2) == b"\x68\x51", "carrier suffix")
        reader.done()
        pages[i] = page
    return b"".join(pages)


def check_funding(funding, transactions):
    used = set()
    for tx, count in zip(transactions, [1, 8, 1]):
        check(len(tx.prev) == count, "wrong funding input count")
        for (txid, i), witness in zip(tx.prev, tx.witnesses):
            check(txid == funding.txid and i < len(funding.outputs) and i not in used,
                  "wrong or repeated funding outpoint")
            used.add(i)
            check(funding.outputs[i][1] == b"\x00\x20" + sha(witness[-1]), "funded P2WSH script")
        if count == 1:
            ((key, script),) = tx.witnesses
            check(len(key) == 32 and script == b"\xa8\x20" + sha(key) + b"\x87", "hashlock")


def word(witness, first):
    """Execute the eight fixed-profile scripts by matching their exact templates."""
    if first:
        *items, key, script = witness
        root = script[1:65]
        prefix = b"\x40" + root + bytes.fromhex("7582012088a820") + sha(key) + b"\x88"
        check(len(key) == 32 and script.startswith(prefix), "pad lock")
        script = script[len(prefix):]
    else:
        *items, script = witness
    m, r = (15, 12) if first else (16, 9)
    check(len(items) == 2 * m, "Winternitz witness length")
    reader = Reader(script)
    header = bytes([0x74, 1, 2 * m, 0x88]) + b"\x6b" * (2 * m)
    check(reader.read(len(header)) == header, "Winternitz stack")
    pool = []
    for _ in range(m + r):
        check(reader.number(1) == 32, "endpoint push")
        pool.append(reader.read(32))
    pool.reverse()
    rank, multiplier = 0, 1
    for distance in range(15, 0, -1):
        group = 2 if distance == 1 and not first else 1
        n = len(pool)
        available = list(range(n))
        chosen = []
        for _ in range(group):
            code = (bytes.fromhex("6c7a6c82012088") + b"\xaa" * (distance // 2)
                    + b"\xa8" * (distance % 2) + b"\x88")
            check(reader.read(len(code)) == code, "Winternitz guard or steps")
            selector, value = items[:2]
            items = items[2:]
            pos = int.from_bytes(selector, "little")
            check(pos < len(pool) and selector == (bytes([pos]) if pos else b"")
                  and len(value) == 32, "selector or node")
            chosen.append(available.pop(pos))
            for _ in range(distance):
                value = sha(value)
            check(value == pool.pop(pos), "Winternitz endpoint")
        index = sum(comb(v, j + 1) for j, v in enumerate(sorted(chosen)))
        rank += multiplier * index
        multiplier *= comb(n, group)
    suffix = b"\x6d" * (r // 2) + b"\x75" * (r % 2) + b"\x51"
    check(reader.read(len(suffix)) == suffix and rank < 2**64, "release rank or suffix")
    reader.done()
    return big(rank)


def xor(a, b):
    check(len(a) == len(b), "unequal lengths")
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def decrypt(parent, carriers, release, length):
    packet = ciphertext(parent, carriers, length)
    words = b"".join(word(w, i == 0) for i, w in enumerate(release.witnesses))
    key, script = release.witnesses[0][-2:]
    root = script[1:65]
    digest = SEALED + b"/release" + root + key + parent.txid + big(length) + packet
    check(hashlib.sha512(digest).digest() == words, "incorrect signed digest")
    stream = hashlib.shake_256(SEALED + b"/pad" + root + key).digest(length)
    return root, xor(stream, packet)


def labels_for(directory, proof, root, tokens, widths):
    manifest = json.loads((directory / "manifest.json").read_text())
    check(manifest["format"] == "sealed-direct-receipt-v1", "receipt version")
    ctx = bytes.fromhex(manifest["context"])
    tables = [bytes.fromhex(s) for s in manifest["tables"]]
    check(len(ctx) == 32 and len(tables) == (len(proof) + 159) // 160
          and all(len(t) == 64 for t in tables), "invalid manifest")
    paths = Reader((directory / "paths.bin").read_bytes())
    locks = hashlib.sha512()
    labels = bytearray()

    def visit(start, bits, token):
        row = paths.read(32)
        if bits == 1:
            choice = (proof[start // 8] >> (7 - start % 8)) & 1
            raw = DIRECT + b"/label" + ctx + big(start) + bytes([choice]) + big(0) + token
            label = hashlib.sha512(raw).digest()[:32]
            labels.extend(label)
            # The path contains the opposite lock, never its preimage.
            locks.update(row + sha(label) if choice else sha(label) + row)
        else:
            raw = DIRECT + b"/row" + ctx + big(start) + bytes([bits]) + token
            left = xor(row, hashlib.sha512(raw).digest()[:32])
            visit(start, bits // 2, left)
            visit(start + bits // 2, bits - bits // 2, xor(token, left))

    start = 0
    raw = Reader(tokens)
    for width in widths:
        visit(start, width, raw.read(32))
        start += width
    raw.done()
    paths.done()
    check(start == len(proof) * 8, "incomplete output")
    header = DIRECT + b"/manifest-locks" + ctx + big(start) + bytes([40, 14]) + big(96)
    check(hashlib.sha512(header + locks.digest() + b"".join(tables)).digest() == root,
          "label locks or table commitments differ from the funded setup")
    check(sha(labels).hex() == manifest["labels_sha256"], "independent labels differ from Rust")
    return labels


def verify(directory, expected_tip=None):
    proof = (directory / "proof.bin").read_bytes()
    check(proof, "empty input")
    full, tail = divmod(len(proof), 5)
    widths = [14, 13, 13] * full + [[], [8], [8, 8], [12, 12], [11, 11, 10]][tail]
    [funding], [parent], *groups, [release], [settlement] = blocks(directory, expected_tip)
    check_funding(funding, [parent, release, settlement])
    carriers = [tx for group in groups for tx in group]
    root, tokens = decrypt(parent, carriers, release, len(widths) * 32)
    labels = labels_for(directory, proof, root, tokens, widths)
    check(settlement.witnesses[0][0] == labels[:32], "settlement did not spend the first label")
    charged = [parent, *carriers, release]
    check(all(t.weight <= 400_000 for t in charged), "transaction over 400,000 WU")
    weight = sum(t.weight for t in charged)
    vbytes = sum(t.vbytes for t in charged)
    print(f"{len(proof)} proof B, {len(charged)} publication tx, {weight} WU, {vbytes} vB "
          f"({vbytes / len(proof):.8f} vB/B), {len(groups) + 2} publication blocks")
    print(f"Commitment {parent.weight} WU, carriers {sorted(t.weight for t in carriers)} WU, "
          f"release {release.weight} WU")
    print(f"Excluded funding {funding.vbytes} vB and settlement test {settlement.vbytes} vB")
    print(f"Proof SHA-256 {sha(proof).hex()}")
    print(f"{len(labels) // 32} labels, SHA-256 {sha(labels).hex()}")
    return labels


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--expect-tip", help="pin the final regtest block hash in display order")
    parser.add_argument("--labels-to", type=Path)
    args = parser.parse_args()
    try:
        output = verify(args.directory, args.expect_tip)
        if args.labels_to is not None:
            args.labels_to.write_bytes(output)
    except (ValueError, IndexError, KeyError, TypeError, OSError) as error:
        parser.error(f"receipt rejected ({error})")
