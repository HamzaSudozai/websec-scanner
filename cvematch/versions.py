"""Version parsing and range comparison. Release candidates sort below finals; letter suffixes (OpenSSL 1.1.1w) sort above."""
import re
from dataclasses import dataclass
from typing import Optional

_PRE = {"a", "alpha", "b", "beta", "rc", "pre", "dev", "snapshot", "m"}


def parse(v):
    key = []
    for t in re.findall(r"\d+|[a-z]+", str(v).strip().lower().lstrip("v")):
        key.append((0, int(t), "") if t.isdigit() else (-1, 0, t) if t in _PRE else (1, 0, t))
    return key


def cmp(a, b):
    ka, kb = parse(a), parse(b)
    n = max(len(ka), len(kb))
    pad = (0, 0, "")
    ka += [pad] * (n - len(ka))
    kb += [pad] * (n - len(kb))
    return (ka > kb) - (ka < kb)


def valid(v):
    return v is not None and bool(re.match(r"^v?\d", str(v).strip().lower()))


def branch(v):
    """(major, minor): the release line a version belongs to."""
    return tuple(t[1] for t in parse(v) if t[0] == 0)[:2]


@dataclass
class Rng:
    lo: Optional[str]
    lo_inc: bool
    hi: Optional[str]
    hi_inc: bool
    status: str = "affected"
    basis: str = ""

    def contains(self, v):
        if self.lo is not None:
            c = cmp(v, self.lo)
            if c < 0 or (c == 0 and not self.lo_inc):
                return False
        if self.hi is not None:
            c = cmp(v, self.hi)
            if c > 0 or (c == 0 and not self.hi_inc):
                return False
        return True
