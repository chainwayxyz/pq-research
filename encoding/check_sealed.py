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


def release():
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


def main():
    payload = 80_000
    full, last = divmod(payload, 268)
    assert (full, last) == (298, 136)
    last_bits, last_nodes, _ = tail(177, 43, 100)
    assert (last_bits, last_nodes) == (8 * last, 17820)
    assert release() == 9596
    nodes = 6844 + 2
    assert full * 382 * 101 + last_nodes + nodes == 11_522_102
    mirror = 317 * 382 * 101 + 192 * 79
    compact = price(32 * (full * 308 + 177))
    assert compact == (10, 2_974_361, 743_591)
    full, last = divmod(payload * 8, BITS)
    slots = full + bool(last)
    direct = price(32 * slots)
    assert direct == (6, 1_596_733, 399_184)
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
