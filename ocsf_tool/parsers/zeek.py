"""Parse Zeek conn.log (TSV) into plain dicts.

Handles real Zeek headers (#separator, #fields, #types, ...). If a file has no
#fields header (like the minimal example in the task sheet) the default
column order below is used.
"""
from __future__ import annotations

from typing import Iterable, Iterator, List, Tuple

from .sysmon import ParseStats

DEFAULT_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"]
DEFAULT_TYPES = ["time", "string", "addr", "port", "addr", "port", "enum"]
REQUIRED = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")
UNSET = {"-", "(empty)"}


def _cast(value: str, zeek_type: str):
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
    fields, types = DEFAULT_FIELDS, DEFAULT_TYPES
    sep = "\t"
    for n, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        where = f"zeek line {n}"
        if line.startswith("#"):
            parts = line.split(sep)
            if parts[0] == "#fields":
                fields = parts[1:]
                types = ["string"] * len(fields)  # until #types arrives
            elif parts[0] == "#types":
                types = parts[1:]
            continue
        cols = line.split(sep)
        if len(cols) < len(fields):
            stats.skip(where, f"expected {len(fields)} columns, got {len(cols)}")
            continue
        try:
            rec = {name: _cast(val, ztype) for name, val, ztype in zip(fields, cols, types)}
        except ValueError as exc:
            stats.skip(where, f"bad value ({exc})")
            continue
        missing = [k for k in REQUIRED if rec.get(k) is None]
        if missing:
            stats.skip(where, "missing fields: " + ", ".join(missing))
            continue
        stats.ok += 1
        yield rec


def parse_zeek_file(path) -> Tuple[List[dict], ParseStats]:
    stats = ParseStats()
    with open(path, "r", encoding="utf-8") as fh:
        records = list(parse_zeek_lines(fh, stats))
    return records, stats
