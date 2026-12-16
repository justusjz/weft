#!/usr/bin/env python3
"""Splits the extracted lib.pvl into types.pvl (the declarations of types:
constructors and field accessors, no functions) and functions.pvl (the
rest), so that weft.pvl can use the crate's types and the functions can use
weft.pvl. Each item of lib.pvl starts with a `(* src: ... *)` comment."""
import pathlib
import re
import sys

src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
text = src.read_text()
parts = re.split(r"(?m)^(?=\(\* src: )", text)
head, items = parts[0], parts[1:]
types = [i for i in items if "letfun" not in i]
functions = [i for i in items if "letfun" in i]
(out / "types.pvl").write_text("".join(types))
(out / "functions.pvl").write_text(head + "".join(functions))
