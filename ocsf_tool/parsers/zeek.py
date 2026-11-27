"""Parse Zeek conn.log (TSV) into plain dicts.

Handles real Zeek headers (#separator, #fields, #types, ...). If a file has no
#fields header (like the minimal example in the task sheet) the default
column order below is used.

WHERE THIS FITS
    conn.log row -> THIS FILE (split, type-cast, validate) -> normalize/zeek.py

WHAT A REAL conn.log LOOKS LIKE
    #separator \\x09                     header lines all start with '#'
    #fields  ts  uid  id.orig_h ...     the column NAMES, tab-separated
    #types   time string addr ...       the column TYPES, same order
    1795687209.2  C12345  192.168.1.10 ...   data rows, tab-separated
    #close ...                          trailer line

So column names and types come from the file itself; that is why this parser
is driven by the headers instead of hard-coding column positions.
"""
from __future__ import annotations

from typing import Iterable, Iterator, List, Tuple

from .sysmon import ParseStats   # same stats class as the Sysmon parser

# Used when the file has no `#fields` line (the minimal 7-column format).
DEFAULT_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"]
DEFAULT_TYPES = ["time", "string", "addr", "port", "addr", "port", "enum"]
# A row missing any of these (after casting) is skipped.
REQUIRED = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")
# Zeek writes "-" for an unset value and "(empty)" for an empty container.
UNSET = {"-", "(empty)"}


def _cast(value: str, zeek_type: str):
    """Convert one text cell to a Python value according to its Zeek type.

    unset marker          -> None   (so later code can test `is None`)
    time, interval        -> float  (seconds)
    port, count, int      -> int
    anything else         -> str    (addr, string, enum, ...)
    A bad number (e.g. port "abc") raises ValueError; the caller skips the row.
    """
    if value in UNSET:
        return None
    if zeek_type in ("time", "interval"):
        return float(value)
    if zeek_type in ("port", "count", "int"):
        return int(value)
    return value


def parse_zeek_lines(lines: Iterable[str], stats: ParseStats | None = None) -> Iterator[dict]:
    """Yield one dict per valid conn.log row, keyed by Zeek field name."""
    stats = stats if stats is not None else ParseStats()
    fields, types = DEFAULT_FIELDS, DEFAULT_TYPES     # replaced if a #fields header shows up
    sep = "\t"
    for n, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        where = f"zeek line {n}"
        if line.startswith("#"):
            # Header/trailer line. Only #fields and #types matter; #separator,
            # #open, #close etc. are ignored (we assume tab-separated).
            parts = line.split(sep)
            if parts[0] == "#fields":
                fields = parts[1:]
                types = ["string"] * len(fields)  # until #types arrives
            elif parts[0] == "#types":
                types = parts[1:]
            continue
        cols = line.split(sep)
        # Too few columns = truncated row. (Extra columns are tolerated; zip() below ignores them.)
        if len(cols) < len(fields):
            stats.skip(where, f"expected {len(fields)} columns, got {len(cols)}")
            continue
        try:
            # Pair each column name with its cell and type, then cast.
            rec = {name: _cast(val, ztype) for name, val, ztype in zip(fields, cols, types)}
        except ValueError as exc:
            stats.skip(where, f"bad value ({exc})")
            continue
        # A required field that was "-" became None in _cast, so it counts as missing.
        missing = [k for k in REQUIRED if rec.get(k) is None]
        if missing:
            stats.skip(where, "missing fields: " + ", ".join(missing))
            continue
        stats.ok += 1
        yield rec


def parse_zeek_file(path) -> Tuple[List[dict], ParseStats]:
    """Read a whole conn.log; return (records, stats)."""
    stats = ParseStats()
    with open(path, "r", encoding="utf-8") as fh:
        records = list(parse_zeek_lines(fh, stats))
    return records, stats
