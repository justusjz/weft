"""Sums a flat perf report by category: crypto, kernel, libc (mostly
memcpy), each shared data-plane structure, and the rest of Weft. Reads the
report on stdin, e.g. for the workers of the receiving instance:

    perf report -i OUT/b.perf --no-children --comm worker-0,worker-1 \\
        --sort dso,sym --stdio -g none | python3 -I scripts/bench/perf_categories.py

The categories go by symbol names, so they are approximate, and need
updating when the code changes.
"""

import collections
import re
import sys

# checked in order: the first match counts
CATEGORIES = [
    ("shared: arc_swap loads", r"arc_swap"),
    ("shared: replay window", r"cmpxchg16b|ReplayWindow"),
    ("shared: work queue", r"work_queue|spmc"),
    ("shared: reorder ring", r"reorder|Drain<"),
    ("shared: buffer pool", r"lifo|buffer::"),
    ("shared: papaya/table", r"papaya|seize|TunnelTable"),
    ("shared: conntrack", r"Conntrack"),
    ("crypto", r"aes|gcm|chacha|poly1305|EVP_AEAD|AeadKey"),
]


def main():
    totals = collections.Counter()
    for line in sys.stdin:
        m = re.match(r"\s+([\d.]+)%\s+(\S+)\s+\[(.)\]\s+(.*)", line)
        if not m:
            continue
        percent, dso, kind, symbol = float(m[1]), m[2], m[3], m[4]
        for name, pattern in CATEGORIES:
            if re.search(pattern, symbol):
                break
        else:
            if kind == "k":
                name = "kernel"
            elif "libc" in dso:
                name = "libc (memcpy etc.)"
            else:
                name = "weft, other"
        totals[name] += percent
    total = sum(totals.values()) or 1
    for name, percent in totals.most_common():
        print(f"  {name:26s} {100 * percent / total:5.1f}%")


main()
