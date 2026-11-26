"""In-memory indexes over normalized OCSF events.

Every index is a plain dict built in one pass, so later lookups are O(1)
instead of scanning every event. All of them hold *references* to the same
event dicts, so the extra memory cost is small.

    proc_by_guid     ProcessGuid           -> process launch event
    proc_by_pid      PID                   -> launch events with that PID, oldest first
                                              (a list: Windows reuses PIDs)
    sysnet_by_tuple  5-tuple               -> Sysmon network events (a list: ports get reused)
    zeek_by_uid      Zeek UID              -> Zeek connection event
"""
from __future__ import annotations

import bisect
from typing import Dict, List, Optional, Tuple

from .constants import CLASS_NETWORK_ACTIVITY, CLASS_PROCESS_ACTIVITY

FiveTuple = Tuple[str, int, str, int, str]


def endpoint_key(event: dict) -> FiveTuple:
    """(src ip, src port, dst ip, dst port, protocol) of a network event."""
    src, dst = event["src_endpoint"], event["dst_endpoint"]
    return (src["ip"], src["port"], dst["ip"], dst["port"],
            event["connection_info"]["protocol_name"].lower())


def is_zeek_connection(event: dict) -> bool:
    return event["class_uid"] == CLASS_NETWORK_ACTIVITY and "uid" in event["connection_info"]


def _created(event: dict) -> int:
    return event["process"]["created_time"]


class EventStore:
    def __init__(self) -> None:
        self.proc_by_guid: Dict[str, dict] = {}
        self.proc_by_pid: Dict[int, List[dict]] = {}
        self.sysnet_by_tuple: Dict[FiveTuple, List[dict]] = {}
        self.zeek_by_uid: Dict[str, dict] = {}
        self.stats: dict = {}

    # ---- building -------------------------------------------------------
    def add(self, event: dict) -> None:
        cls = event["class_uid"]
        if cls == CLASS_PROCESS_ACTIVITY:
            proc = event["process"]
            if proc.get("uid"):
                self.proc_by_guid.setdefault(proc["uid"], event)
            same_pid = self.proc_by_pid.setdefault(proc["pid"], [])
            same_pid.append(event)
            same_pid.sort(key=_created)       # stable; near-sorted input is cheap for timsort
        elif cls == CLASS_NETWORK_ACTIVITY:
            if is_zeek_connection(event):
                self.zeek_by_uid.setdefault(event["connection_info"]["uid"], event)
            elif event.get("actor", {}).get("process"):
                self.sysnet_by_tuple.setdefault(endpoint_key(event), []).append(event)

    def add_all(self, events) -> "EventStore":
        for ev in events:
            self.add(ev)
        return self

    @classmethod
    def from_files(cls, sysmon_path, zeek_path) -> "EventStore":
        from .pipeline import normalize_sysmon_file, normalize_zeek_file
        store = cls()
        sysmon_events, sysmon_stats = normalize_sysmon_file(sysmon_path)
        zeek_events, zeek_stats = normalize_zeek_file(zeek_path)
        store.add_all(sysmon_events).add_all(zeek_events)
        store.stats = {"sysmon": sysmon_stats, "zeek": zeek_stats}
        return store

    # ---- lookups --------------------------------------------------------
    def process_at(self, pid: int, time_ms: int) -> Optional[dict]:
        """The launch event of the process that held `pid` at `time_ms`:
        the most recent one created at or before that moment (handles PID reuse)."""
        events = self.proc_by_pid.get(pid, [])
        times = [_created(e) for e in events]
        i = bisect.bisect_right(times, time_ms)
        return events[i - 1] if i else None
