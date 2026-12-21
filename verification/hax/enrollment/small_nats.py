#!/usr/bin/env python3
"""Copies hax's primitives.pvl, with the bridge between the literals nat_0
.. nat_16 and ProVerif's nat (nat2native, native2nat) cut down to nat_0 ..
nat_MAX: the comparisons of the extracted code go through it, and each case
of it multiplies the clauses ProVerif makes. The roles only use these
times (see README.md).

Usage: small_nats.py PRIMITIVES OUT MAX"""
import re
import sys

src, out, top = sys.argv[1], sys.argv[2], int(sys.argv[3])
text = open(src).read()
to_native = "letfun nat2native(x: bitstring) =\n  " + "\n  else ".join(
    f"let (= nat_{i}) = x in {i}" for i in range(top + 1)) + ".\n"
to_nat = "letfun native2nat(n: nat) =\n  " + "\n  else ".join(
    f"if n = {i} then nat_{i}" for i in range(top + 1)) + "\n  else construct_fail().\n"
text, a = re.subn(r"letfun nat2native\(x: bitstring\) =.*?\.\n", to_native, text, flags=re.S)
text, b = re.subn(r"letfun native2nat\(n: nat\) =.*?construct_fail\(\)\.\n", to_nat, text, flags=re.S)
assert a == 1 and b == 1, "primitives.pvl changed: nat2native/native2nat not found"
open(out, "w").write(text)
