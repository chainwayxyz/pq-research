"""Recompute both 80,000-byte staged budgets using only Python integers."""
from collections import Counter
from math import comb, factorial, prod

STANDARD = 400_000
BITS = 13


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


def main():
    inline_bound()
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
    full, last = divmod(payload * 8, BITS)
    slots = full + bool(last)
    direct = price(32 * slots)
    assert direct == (6, 1_601_814, 400_455)
    table, pairs = dictionary(BITS)
    short_table, short_pairs = dictionary(last)
    public = full * (table + 4 * (1 << BITS)) + short_table + 4 * (1 << last)
    assert public == 14_956_508_416
    for name, (tx, wu, vb) in [('sealed', compact), ('sealed-direct', direct)]:
        assert vb < 25 * payload
        print(f'{name}   {tx} tx   {wu:,} WU   {vb:,} vB   {vb/payload:.5f} vB/B')
    labels = 2 * payload * 8
    targets = nodes + labels + (1 << BITS)
    aliases = comb(nodes + 2 * labels, 2) + full * pairs + short_pairs
    q = 2**100 + 9790
    numerator = 16 * q**2 * targets + aliases
    assert numerator < 16 * q**2 * mirror + comb(mirror, 2)
    print(f'{slots:,} direct symbols   {public:,} converter B   '
          f'{numerator/2**256:.4g} one-copy component bound')


if __name__ == '__main__':
    main()
