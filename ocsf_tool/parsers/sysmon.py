"""Parse mock Sysmon-style JSON lines into plain dicts.

WHERE THIS FITS
    raw file line -> THIS FILE (parse + light validation) -> normalize/sysmon.py

INPUT FORMAT
    JSON Lines: one JSON object per line, e.g.
        {"EventID": 1, "UtcTime": "2026-11-26 10:00:05.120", "ProcessId": 1234, ...}

THREE OUTCOMES FOR EVERY LINE (all counted in ParseStats, nothing vanishes silently)
    ok       valid line for an EventID we handle (1 or 3)  -> yielded to the caller
    ignored  well-formed, but an EventID we do not handle  (e.g. EventID 11)
    skipped  malformed: bad JSON, no integer EventID, or a required field missing

The parser checks that required fields are PRESENT, not that their values have
the right type; the normalizers do the int()/time conversions.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Tuple

from ..constants import SYSMON_NETWORK_CONNECT, SYSMON_PROCESS_CREATE

# Fields that must be present for each supported EventID. A record missing any
# of these is skipped. Optional fields (ProcessGuid, CommandLine, User, ...) are
# deliberately absent: the normalizers handle their absence.
REQUIRED = {
    SYSMON_PROCESS_CREATE: ("UtcTime", "ProcessId", "Image", "ParentProcessId"),
    SYSMON_NETWORK_CONNECT: (
        "UtcTime", "ProcessId", "Image",
        "SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Protocol",
    ),
}


@dataclass
class ParseStats:
    """Counts so malformed input is reported, never silently dropped.

    Shared by the Zeek parser too, so the CLI can print one consistent summary.
    """
    ok: int = 0
    skipped: int = 0      # malformed: bad JSON, missing required fields
    ignored: int = 0      # well-formed but an event type we do not handle
    errors: List[str] = field(default_factory=list)   # human-readable reason per skipped line

    def skip(self, where: str, why: str) -> None:
        """Record one skipped line, e.g. skip("sysmon line 7", "invalid JSON (...)")."""
        self.skipped += 1
        self.errors.append(f"{where}: {why}")


def parse_sysmon_lines(lines: Iterable[str], stats: ParseStats | None = None) -> Iterator[dict]:
    """Yield one dict per valid EventID 1 / EventID 3 line.

    This is a generator: it is lazy, so it works on any iterable of lines (a
    file handle or a plain list in tests). `stats` is filled in as it goes.
    """
    stats = stats if stats is not None else ParseStats()
    # start=1 so error messages use human line numbers (blank lines still count).
    for n, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:                       # blank lines are not errors and are not counted
            continue
        where = f"sysmon line {n}"
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            stats.skip(where, f"invalid JSON ({exc.msg})")   # e.g. a truncated line
            continue
        # Valid JSON is not enough: it must be an object with an integer EventID
        # (so "1" as a string, or a bare list like [], is rejected).
        if not isinstance(rec, dict) or not isinstance(rec.get("EventID"), int):
            stats.skip(where, "missing integer EventID")
            continue
        required = REQUIRED.get(rec["EventID"])
        if required is None:               # an EventID we don't handle: not an error
            stats.ignored += 1
            continue
        # `in (None, "")` treats a missing, null or empty value as missing, but
        # still accepts legitimate falsy values such as 0.
        missing = [k for k in required if rec.get(k) in (None, "")]
        if missing:
            stats.skip(where, "missing fields: " + ", ".join(missing))
            continue
        stats.ok += 1
        yield rec


def parse_sysmon_file(path) -> Tuple[List[dict], ParseStats]:
    """Read a whole file; return (records, stats). Eager (builds a list), unlike the generator above."""
    stats = ParseStats()
    with open(path, "r", encoding="utf-8") as fh:
        records = list(parse_sysmon_lines(fh, stats))
    return records, stats
