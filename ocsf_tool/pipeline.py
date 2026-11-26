"""File -> normalized OCSF events (parse + normalize in one call)."""
from __future__ import annotations

from typing import List, Tuple

from .normalize.sysmon import normalize_sysmon
from .normalize.zeek import normalize_zeek_conn
from .parsers.sysmon import ParseStats, parse_sysmon_file
from .parsers.zeek import parse_zeek_file


def normalize_sysmon_file(path) -> Tuple[List[dict], ParseStats]:
    records, stats = parse_sysmon_file(path)
    return [normalize_sysmon(r) for r in records], stats


def normalize_zeek_file(path) -> Tuple[List[dict], ParseStats]:
    records, stats = parse_zeek_file(path)
    return [normalize_zeek_conn(r) for r in records], stats
