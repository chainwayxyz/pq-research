"""Independent standard-library check of the compact code and replay weights.

Run with Python 3.9+. This evaluates integer ranks and Script byte counts only.
No signing keys, Rust program, node or network access are needed.
"""
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256, shake_256
from math import comb


# Counts are in increasing logical digit order. Digit 100 is omitted.
NOMINAL = (
    0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 1, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 4, 3, 3, 3, 4, 4, 3, 5, 4, 4, 4, 4, 5, 4, 4, 5, 4, 6, 5,
    5, 5, 6, 6, 5, 6, 7, 6, 6, 7, 7, 6, 7, 7, 8, 7, 8, 7, 10, 10,
)
MOBILE = (
    0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 2, 1, 1, 1, 2, 2, 1, 2, 1, 1, 1, 1, 2, 1, 1, 2, 1, 2, 2,
    1, 1, 2, 2, 1, 2, 2, 2, 1, 2, 2, 1, 1, 2, 2, 1, 2, 1, 3, 3,
)
MOVERS = [d for d, n in enumerate(MOBILE) for _ in range(n)]
FIXED = [d for d in range(100) for _ in range(NOMINAL[d] - MOBILE[d])]
GROUPED = [i for i, n in enumerate([0, 17, 9, 7, 5, 4, 3, 2, 2]) for _ in range(n)][::-1]
UNIVERSAL = [2] * 42 + [1] * 60


def build():
    """Enumerate parents from live children using unbounded integers."""
    states = {(0, 0): 1}
    stages = []
    for d in reversed(range(100)):
        x = 100 - d
        lo = max(0, min(113, x * (18500 - 36 * x) // 10000 - 17))
        branches = defaultdict(list)
        pool = 74 + sum(NOMINAL[d:])
        for (b, left), capacity in states.items():
            q = b + left
            if not (lo <= q < lo + 32):
                continue
            for a in range(min(5, b + MOBILE[d]) + 1):
                if d == 0 and (a, q) != (0, 144):
                    continue
                radix = comb(pool - a, NOMINAL[d] + b - a)
                branches[a, q].append((b, capacity * radix, radix))
        totals = {key: sum(t[1] for t in row) for key, row in branches.items()}
        shift = max(0, max(totals.values()).bit_length() - 40) if d else 0
        states = {key: v >> shift for key, v in totals.items() if v >> shift}
        stages.append((shift, {k: sorted(row) for k, row in branches.items()}, states))
    bits = sum(s for s, _, _ in stages)
    assert (bits, states[0, 144]) == (2104, 1180611172631)
    assert (states[0, 144] << bits).bit_length() - 1 == 2144
    return stages[::-1]


STAGES = build()


def count_placements(window, limit=5):
    """Count all digit vectors before carry rounding, starting at the root."""
    pools = [382 - sum(NOMINAL[:d]) for d in range(100)]

    @lru_cache(None)
    def required(d, a):
        # With a crossings at d, at least a - MOBILE[d] must continue.
        # This minimum is monotone in a. At d=100 only zero is legal.
        if d == 100:
            return 0 if a == 0 else 145
        return a + required(d + 1, max(0, a - MOBILE[d]))

    @lru_cache(None)
    def count(d, a, q):
        if d == 100:
            return int((a, q) == (0, 0))
        if window:
            x = 100 - d
            start = min(113, max(0, x * (18500 - 36 * x) // 10000 - 17))
            if not start <= q < start + 32:
                return 0
        # Distinct b give distinct counts for this digit. For each
        # count, any subset of the free coordinates can be used.
        ways = 0
        for b in range(max(0, a - MOBILE[d]), min(limit, q) + 1):
            if required(d + 1, b) > q:
                break
            ways += comb(pools[d] - a, NOMINAL[d] + b - a) * count(d + 1, b, q - b)
        return ways

    result = count(0, 0, 144)
    count.cache_clear()
    required.cache_clear()
    return result


def assign(digits, pool, d, k, index):
    """Unrank a colex subset by binary searching its last member first."""
    for t in range(k, 0, -1):
        a, b = t - 1, len(pool)
        while a + 1 < b:
            mid = (a + b) // 2
            if comb(mid, t) <= index:
                a = mid
            else:
                b = mid
        index -= comb(a, t)
        digits[pool.pop(a)] = d
    assert index == 0


def place(rank):
    pool = list(range(382))
    digits = [100] * 382
    f = [0]
    carry, rest = divmod(rank, 2**2104)
    bits, q = 2104, 144
    for d, (shift, branches, states) in enumerate(STAGES):
        a = f[-1]
        assert carry < states[a, q]
        bits -= shift
        chunk, rest = divmod(rest, 1 << bits)
        value = (carry << shift) + chunk
        for b, size, radix in branches[a, q]:
            if value < size:
                break
            value -= size
        else:
            raise AssertionError("branch missing")
        carry, index = divmod(value, radix)
        assign(digits, pool, d, NOMINAL[d] + b - a, index)
        f.append(b)
        q -= b
    assert (carry, q, f[-1], bits, len(pool)) == (0, 0, 0, 0, 74)
    assert sum(100 - d for d in digits) == 9440
    return digits, f


def universal(f):
    lengths = [0] * 120
    live = []
    for d in reversed(range(1, 100)):
        live.sort(key=lambda i: 1 - lengths[i] % 2)
        live = (live + [i for i, digit in enumerate(MOVERS) if digit == d])[:f[d]]
        assert len(live) == f[d]
        for i in live:
            lengths[i] += 1
    moves = []
    for step, stop in ((2, 42), (1, 102)):
        for i in reversed(range(120)):
            while lengths[i] >= step and len(moves) < stop:
                lengths[i] -= step
                moves.append((step, i))
    assert not any(lengths)
    return moves


def grouped(f, edges, latest):
    remainder = f.copy()
    cuts = [[] for _ in f]
    for step in GROUPED:
        candidates = []
        for j in range(1, 101 - step):
            i = j + step - 1
            if min(remainder[j:i + 1]) == 0:
                continue
            slope = (remainder[j] > remainder[j - 1]) + (remainder[i] > remainder[i + 1])
            boundary = (remainder[j - 1] == 0) + (remainder[i + 1] == 0)
            candidates.append((slope, boundary if edges else 0, i if latest else -i, i))
        if not candidates:
            return None
        i = max(candidates)[-1]
        for j in range(i + 1 - step, i + 1):
            remainder[j] -= 1
        cuts[i].append(step)
    assert sum(remainder) == 0
    live = [[] for _ in f]
    moves = []
    for d in reversed(range(1, 100)):
        supply = live[d] + [i for i, digit in enumerate(MOVERS) if digit == d]
        assert len(supply) >= len(cuts[d])
        for step, index in zip(cuts[d], supply):
            moves.append((step, index))
            live[d - step].append(index)
    return sorted(moves, reverse=True)


def number(n):
    return (n.bit_length() + 8) // 8 if n else 0


def selector_cost(digits, order):
    remaining = digits.copy()
    forward, reverse = 0, 0
    for d in order:
        i = remaining.index(d)
        forward += number(i)
        reverse += number(len(remaining) - 1 - i)
        remaining.pop(i)
    assert all(x == max(digits) for x in remaining)
    return forward, reverse


def price(digits, moves, short):
    values, pool = MOVERS.copy(), list(range(120))
    selector_bytes = 0
    for step, i in moves:
        selector_bytes += number(119 - pool.index(i))
        values[i] -= step
        pool.remove(i)
        pool.append(i)
    steps = [v for v, _ in moves]
    assert steps == (GROUPED if short else UNIVERSAL)
    assert sum(steps) == 144
    forward, reverse = selector_cost(digits, [values[i] for i in pool] + FIXED)
    # Base control is depth 1. Each additional level costs 32 bytes.
    if short:
        leaf, payload = "grouped", forward
    elif reverse + 32 < forward:
        leaf, payload = "reversed", reverse + 64
    else:
        leaf, payload = "universal", forward + 32
    hashes = sum(n * ((101 - i) // 2) for i, n in enumerate(NOMINAL))
    static = 6 + 6 * 188 + 9 * 120 + 33 * 382 + 37 + hashes
    script = static + 3 * len(steps) + sum((v + 1) // 2 for v in steps)
    assert script == (19815 if short else 19989)
    return 236 + 34 * 308 + payload + len(steps) + selector_bytes + script, leaf


@lru_cache(None)
def full(rank):
    digits, f = place(rank)
    best = price(digits, universal(f), False)
    for edges, latest in [(True, False), (True, True), (False, False), (False, True)]:
        moves = grouped(f, edges, latest)
        if moves:
            other = price(digits, moves, True)
            return other if other[0] <= best[0] else best
    return best


def tail(rank):
    distances = [h for _, h in sorted(
        ((k**16) << ((h + 1) // 2), h) for k in range(1, 17) for h in range(1, 101)
    )[:177]]
    assert max(distances) == 80
    counts = Counter(80 - h for h in distances)
    pool, digits = list(range(220)), [80] * 220
    ways = 1
    for d, k in sorted(counts.items()):
        radix = comb(len(pool), k)
        ways *= radix
        rank, index = divmod(rank, radix)
        assign(digits, pool, d, k, index)
    assert ways.bit_length() == 1089 and not rank and len(pool) == 43
    forward, _ = selector_cost(digits, sorted(counts.elements()))
    script = 6 + 6 * 177 + 220 * 33 + sum((d + 1) // 2 for d in distances) + 22
    assert script == 10881
    return 236 + 34 * 177 + forward + script


def check(name, data, expected):
    proof = int.from_bytes(data, "big")
    assert len(data) == 80000
    costs, leaves = zip(*(full(int.from_bytes(data[i:i + 268], "big"))
                          for i in range(0, 268 * 298, 268)))
    costs = list(costs) + [tail(proof % 2**1088)]
    print(name, sha256(data).hexdigest(), dict(Counter(leaves)))
    for guard, target in zip([0, 4], expected):
        inputs = [c + guard * (308 if i < 298 else 177) for i, c in enumerate(costs)]
        weights = [214 + sum(inputs[i:i + 12]) for i in range(0, len(inputs), 12)]
        wu, vb = sum(weights), sum((w + 3) // 4 for w in weights)
        assert len(weights) == 25 and max(weights) <= 400000
        assert (wu, vb) == target, (wu, vb, target)
        print(" ", "compact-strict" if guard else "compact", wu, "WU", vb, "vB")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable the checks")
    # Inclusion-exclusion for 308 distances in 1..100 adding up to 9440.
    after_minimum = 9440 - 308
    count = comb(382, 308) * sum(
        (-1)**k * comb(308, k) * comb(after_minimum - 100 * k + 307, 307)
        for k in range(after_minimum // 100 + 1)
    )
    assert count.bit_length() - 1 == 2192
    print("Capacity 2144 bits per slot, upper bound 2192 for the same distances")
    windowed = count_placements(True)
    unrestricted_q = count_placements(False)
    unrestricted = count_placements(False, limit=144)
    assert 2**2144 <= (1180611172631 << 2104) <= windowed < 2**2145
    assert 2**2145 <= unrestricted_q <= unrestricted < 2**2146
    print("Exact capacity is 2144 bits with the window and 2145 even with arbitrary crossings")
    for value in [0, 1, (1 << 2144) - 1, int.from_bytes(bytes(range(256)) + bytes(range(12)), "big")]:
        print("Digit SHA256 and input weight", sha256(bytes(place(value)[0])).hexdigest(), full(value))
    check("Counter", (bytes(range(256)) * 313)[:80000],
          [(9268941, 2317244), (9636785, 2409205)])
    check("SHAKE256", shake_256(b"pq-research/compact-measurement/v1").digest(80000),
          [(9269425, 2317367), (9637269, 2409328)])
    check("Zeros", bytes(80000), [(9183303, 2295838), (9551147, 2387799)])
    check("Ones", b"\xff" * 80000, [(9341737, 2335447), (9709581, 2427408)])
