"""Parse mock Sysmon-style JSON lines into plain dicts."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Tuple

from ..constants import SYSMON_NETWORK_CONNECT, SYSMON_PROCESS_CREATE

REQUIRED = {
    SYSMON_PROCESS_CREATE: ("UtcTime", "ProcessId", "Image", "ParentProcessId"),
    SYSMON_NETWORK_CONNECT: (
        "UtcTime", "ProcessId", "Image",
        "SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Protocol",
    ),
}


@dataclass
class ParseStats:
    """Counts so malformed input is reported, never silently dropped."""
    ok: int = 0
    skipped: int = 0      # malformed: bad JSON, missing required fields
    ignored: int = 0      # well-formed but an event type we do not handle
    errors: List[str] = field(default_factory=list)

    def skip(self, where: str, why: str) -> None:
        self.skipped += 1
        self.errors.append(f"{where}: {why}")


def parse_sysmon_lines(lines: Iterable[str], stats: ParseStats | None = None) -> Iterator[dict]:
    """Yield one dict per valid EventID 1 / EventID 3 line."""
    stats = stats if stats is not None else ParseStats()
    for n, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        where = f"sysmon line {n}"
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            stats.skip(where, f"invalid JSON ({exc.msg})")
            continue
        if not isinstance(rec, dict) or not isinstance(rec.get("EventID"), int):
            stats.skip(where, "missing integer EventID")
            continue
        required = REQUIRED.get(rec["EventID"])
        if required is None:
            stats.ignored += 1
            continue
        missing = [k for k in required if rec.get(k) in (None, "")]
        if missing:
            stats.skip(where, "missing fields: " + ", ".join(missing))
            continue
        stats.ok += 1
        yield rec


def parse_sysmon_file(path) -> Tuple[List[dict], ParseStats]:
    stats = ParseStats()
    with open(path, "r", encoding="utf-8") as fh:
        records = list(parse_sysmon_lines(fh, stats))
    return records, stats
