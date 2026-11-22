"""Small, dependency-free version comparison good enough for advisory ranges."""
from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_PRE = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "pre": -1}


def _generic_key(v: str):
    v = v.strip().lstrip("vV=")
    main, _, pre = v.partition("-")
    main = main.split("+")[0]
    parts = []
    for p in re.split(r"[.]", main):
        m = re.match(r"(\d+)(.*)", p)
        parts.append((int(m.group(1)), m.group(2)) if m else (0, p))
    while len(parts) < 4:
        parts.append((0, ""))
    # release (no prerelease) sorts after any prerelease of the same version
    if pre:
        tag = re.match(r"[a-zA-Z]+", pre)
        num = re.search(r"\d+", pre)
        pkey = (0, _PRE.get(tag.group(0).lower() if tag else "", -1), int(num.group(0)) if num else 0)
    else:
        pkey = (1, 0, 0)
    return (tuple(parts), pkey)


def key(version: str, ecosystem: str = ""):
    if ecosystem.lower() == "pypi":
        try:
            return (0, Version(version))
        except InvalidVersion:
            pass
    return (1, _generic_key(version))


def compare(a: str, b: str, ecosystem: str = "") -> int:
    ka, kb = key(a, ecosystem), key(b, ecosystem)
    if ka[0] != kb[0]:  # mixed parse modes: fall back to generic for both
        ka, kb = (1, _generic_key(a)), (1, _generic_key(b))
    return (ka > kb) - (ka < kb)


def is_concrete(version: str) -> bool:
    return bool(version) and bool(re.match(r"^v?\d+(\.\d+)*([-.+a-zA-Z0-9]*)$", version)) and "*" not in version


def in_range(version: str, range_str: str, ecosystem: str = "") -> bool | None:
    """GHSA-style range, e.g. '>= 1.0, < 1.2.3' or '= 2.0'. None if version unknown."""
    if not is_concrete(version):
        return None
    if not range_str:
        return True
    for clause in range_str.split(","):
        clause = clause.strip()
        m = re.match(r"^(>=|<=|>|<|=|==)?\s*(.+)$", clause)
        if not m:
            continue
        op, target = m.group(1) or "=", m.group(2).strip()
        c = compare(version, target, ecosystem)
        ok = {">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "=": c == 0, "==": c == 0}[op]
        if not ok:
            return False
    return True


def pick_fixed(current: str, fixed_versions, ecosystem: str = "") -> str:
    """Smallest fixed version above `current` (or the smallest overall)."""
    fixed = sorted({f for f in fixed_versions if f}, key=lambda f: key(f, ecosystem))
    if not fixed:
        return ""
    if is_concrete(current):
        above = [f for f in fixed if compare(f, current, ecosystem) > 0]
        if above:
            return above[0]
    return fixed[-1]
