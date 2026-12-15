"""CPU use per thread type of the two instances of scripts/bench/tunnel.sh,
from the /proc snapshots it takes before and after the measurement:

    python3 -I scripts/bench/cpu.py OUT SECONDS
"""

import collections
import os
import sys

TICKS = os.sysconf("SC_CLK_TCK")


def load(path):
    threads = {}
    for line in open(path):
        pid, stat = line.split(" ", 1)
        tid, rest = stat.split(" (", 1)
        comm, rest = rest.rsplit(") ", 1)
        fields = rest.split()
        # utime and stime: fields 14 and 15 of /proc/*/stat
        threads[(pid, tid)] = (comm, int(fields[11]), int(fields[12]))
    return threads


def main():
    out, secs = sys.argv[1], float(sys.argv[2])
    before, after = load(out + "/cpu0"), load(out + "/cpu1")
    for i, pid in enumerate(sorted({key[0] for key in after}, key=int)):
        types = collections.defaultdict(lambda: [0.0, 0.0, 0])
        for key, (comm, user, sys_) in after.items():
            if key[0] != pid:
                continue
            _, user0, sys0 = before.get(key, (comm, 0, 0))
            # worker-0, worker-1, ... are one type
            name = comm.rstrip("0123456789").rstrip("-") or comm
            types[name][0] += (user - user0) / TICKS / secs * 100
            types[name][1] += (sys_ - sys0) / TICKS / secs * 100
            types[name][2] += 1
        label = "A (sender)" if i == 0 else "B (receiver)"
        print(
            f"{label}: "
            + ", ".join(
                f"{name} x{count}: {user:.0f}% user + {sys_:.0f}% sys"
                for name, (user, sys_, count) in sorted(types.items())
                if user + sys_ >= 1
            )
        )


main()
