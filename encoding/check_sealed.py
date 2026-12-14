"""Recompute both 80,000-byte staged budgets using only Python integers."""
from collections import Counter
from math import comb, factorial, prod

STANDARD = 400_000
WIDTHS = (14, 13, 13)


def size(n):
    return 1 if n < 253 else 3 if n <= 65535 else 5


def program(length):
    full, tail = divmod(length, 520)
    push = 3 if tail > 255 else 2 if tail > 75 else int(tail != 0)
    return 4 + 523 * full + tail + push


def carrier(length):
    script = program(length)
    return 4 * (4 + 1 + 41 + 1 + 43 + 4) + 2 + 1 + size(script) + script + 34


def tail(opened, omitted, height):
    choices = sorted(
        (k**16 * 2**((d + 1) // 2), d)
        for k in range(1, 17) for d in range(1, 101)
    )[:308]
    distances = [d for _, d in choices if d <= height][:opened]
    assert len(distances) == opened
    n = opened + omitted
    counts = Counter(distances)
    placements = factorial(n) // (factorial(omitted) * prod(factorial(c) for c in counts.values()))
    return placements.bit_length() - 1, n * (1 + max(distances)), distances


def taproot_release():
    bits, nodes, distances = tail(91, 25, 69)
    assert (bits, nodes, sum(distances)) == (512, 6844, 2090)
    # All selectors are bounded by 115, so each fits one ScriptNum byte.
    n, m, r = 116, 91, 25
    script = (
        6 + 2 * m + 33 * n + 8 * m + (r + 1) // 2
        + sum((d + 1) // 2 for d in distances)
        + 66 + 39
    )
    items = size(2 * m + 3) + (33 + 2) * m + 33
    return 4 * (4 + 1 + 41 + 1 + 43 + 4) + 2 + items + size(script) + script + 66


def release():
    # All signatures use explicit width guards. OP_1 through OP_16 and
    # data pushes do not count toward the P2WSH limit of 201 opcodes.
    weight = 4 * (4 + 1 + 1 + 43 + 4) + 2
    vertices = 2
    for i in range(8):
        m, r = (15, 12) if i == 0 else (16, 9)
        bits, nodes, distances = tail(m, r, 15)
        vertices += nodes
        hashes = sum((d + 1) // 2 for d in distances)
        ops = 2 + 8 * m + hashes + (r + 1) // 2 + 5 * (i == 0)
        script = 5 + 10 * m + 33 * (m + r) + hashes + (r + 1) // 2 + 105 * (i == 0)
        assert bits == 64 and ops <= 201 and script <= 3600
        assert 2 * m + (i == 0) <= 100
        weight += 4 * 41 + 1 + 35 * m + 33 * (i == 0) + size(script) + script
    assert vertices == 3234
    return weight


def price(packet):
    page = 397_285
    assert program(page) == 399_582
    assert carrier(page) == STANDARD < carrier(page + 1)
    pages = [carrier(min(packet - i, page)) for i in range(0, packet, page)]
    parent = 4 * (4 + 1 + 41 + size(len(pages)) + 43 * len(pages) + 4) + 2 + 1 + 33 + 36
    weights = [parent, *pages, release()]
    assert all(0 < w <= STANDARD for w in weights)
    return len(weights), sum(weights), sum((w + 3) // 4 for w in weights)


def dictionary(width):
    if width == 1:
        return 64, 0
    a, x = dictionary(width // 2)
    b, y = dictionary(width - width // 2)
    return a + b + 32 * (1 << width), x + y + comb(1 << width, 2)


def inline_bound():
    """An exact upper bound for the single-chain sum at 12.5 WU/bit."""
    from fractions import Fraction
    upper = Fraction(9461, 10000)
    assert upper**25 > Fraction(1, 4)
    total = upper**33 + sum(upper**(67 + (d + 1) // 2) for d in range(1, 101))
    assert total < 1
    print(f'Inline chain sum below {float(total):.8f} at 25 vB/B')


def reference_vector():
    """Five-byte cross-language test. All keys here are public test data."""
    from hashlib import sha256, sha512

    domain = b"pq-research/sealed-direct/v3"
    ctx = bytes(range(32))
    proof = bytes.fromhex("ac73919a75")
    tape = bytearray()
    labels = bytearray()

    def selected(i):
        return (proof[i // 8] >> (7 - i % 8)) & 1

    def key(i, bit):
        raw = sha256(b"pq-research/lookup-fixture" + bytes([i, bit])).digest()
        return int.from_bytes(raw, 'big')

    def word(x):
        return x.to_bytes(32, 'big')

    def make(i, width, root):
        pos = i.to_bytes(8, 'big')
        if width == 1:
            for bit in range(2):
                query = domain + b"/label" + ctx + pos + bytes([bit]) + bytes(8) + word(key(i, bit))
                label = sha512(query).digest()[:32]
                tape.extend(sha256(label).digest())
                if selected(i) == bit:
                    labels.extend(label)
            return [key(i, 0), key(i, 1)]
        mid = width // 2
        left = make(i, mid, False)
        right = make(i + mid, width - mid, False)
        tags = bytearray()
        tokens = []
        for a in left:
            for b in right:
                t = a ^ b
                tokens.append(t)
                pad = sha512(domain + b"/row" + ctx + pos + bytes([width]) + word(t)).digest()
                tape.extend(word(a ^ int.from_bytes(pad[:32], 'big')))
                if root:
                    tags.append(pad[32])
        tape.extend(tags)
        return tokens

    packet = bytearray()
    for i, width in [(0, 14), (14, 13), (27, 13)]:
        keys = make(i, width, True)
        index = int.from_bytes(proof, 'big') >> (40 - i - width) & ((1 << width) - 1)
        packet.extend(word(keys[index]))
    assert (len(tape), len(packet), len(labels)) == (1_110_528, 96, 1280)
    return tuple(sha256(data).hexdigest() for data in (tape, packet, labels))


def main():
    inline_bound()
    assert reference_vector() == (
        "ab46170f170e6679deaba9fccccc7593ceda656184feb1ecf008ef2356259378",
        "eaa5c5f449ebebd77ef6e2c6dbb25b2e12963cb88cbe6605c195a494c8755122",
        "d31fb005b9ee44446b7abf11f30c5dd506248ab80e329e79faaa1da7c098298c",
    )
    payload = 80_000
    full, last = divmod(payload, 268)
    assert (full, last) == (298, 136)
    last_bits, last_nodes, _ = tail(177, 43, 100)
    assert (last_bits, last_nodes) == (8 * last, 17820)
    assert taproot_release() == 9596 and release() == 14677
    nodes = 3232 + 2
    assert full * 382 * 101 + last_nodes + nodes == 11_518_490
    mirror = 317 * 382 * 101 + 192 * 79
    compact = price(32 * (full * 308 + 177))
    assert compact == (10, 2_979_442, 744_862)
    full, last = divmod(payload * 8, sum(WIDTHS))
    assert last == 0
    slots = full * len(WIDTHS)
    direct = price(32 * slots)
    assert direct == (6, 1_562_194, 390_550)
    public = full * sum(dictionary(w)[0] + (1 << w) for w in WIDTHS)
    assert public == 17_768_448_000
    for name, (tx, wu, vb) in [('sealed', compact), ('sealed-direct', direct)]:
        assert vb < 25 * payload
        print(f'{name}   {tx} tx   {wu:,} WU   {vb:,} vB   {vb/payload:.5f} vB/B')
    labels = 2 * payload * 8
    targets = nodes + labels + (1 << max(WIDTHS))
    aliases = comb(nodes + 2 * labels, 2) + full * sum(dictionary(w)[1] for w in WIDTHS)
    q = 2**100 + 9790
    numerator = 16 * q**2 * targets + aliases
    assert numerator < 16 * q**2 * mirror + comb(mirror, 2)
    print(f'{slots:,} direct symbols   {public:,} converter B   '
          f'{numerator/2**256:.4g} one-copy component bound')


if __name__ == '__main__':
    main()
