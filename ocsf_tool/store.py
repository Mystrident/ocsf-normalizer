"""In-memory indexes over normalized OCSF events.

Every index is a plain dict built in one pass, so later lookups are O(1)
instead of scanning every event. All of them hold *references* to the same
event dicts, so the extra memory cost is small.

    proc_by_guid     ProcessGuid           -> process launch event
    proc_by_pid      PID                   -> launch events with that PID, oldest first
                                              (a list: Windows reuses PIDs)
    sysnet_by_tuple  5-tuple               -> Sysmon network events (a list: ports get reused)
    zeek_by_uid      Zeek UID              -> Zeek connection event

WHY THESE FOUR (each answers one question asked by correlate.py / tree.py)
    zeek_by_uid      "which connection did the user ask about?"
    sysnet_by_tuple  "which Sysmon network events could be that connection?"
    proc_by_guid     "who is this process / its parent?"  (exact, GUIDs are unique)
    proc_by_pid      "who held this PID at that time?"    (fallback when no GUID)
"""
from __future__ import annotations

import bisect
from typing import Dict, List, Optional, Tuple

from .constants import CLASS_NETWORK_ACTIVITY, CLASS_PROCESS_ACTIVITY

# (src ip, src port, dst ip, dst port, protocol)
FiveTuple = Tuple[str, int, str, int, str]


def endpoint_key(event: dict) -> FiveTuple:
    """(src ip, src port, dst ip, dst port, protocol) of a network event.

    Works for BOTH Sysmon and Zeek events, because both were normalized to the
    same OCSF shape. Protocol is lowercased so "TCP" == "tcp". This key is what
    lets us join the two sources.
    """
    src, dst = event["src_endpoint"], event["dst_endpoint"]
    return (src["ip"], src["port"], dst["ip"], dst["port"],
            event["connection_info"]["protocol_name"].lower())


def is_zeek_connection(event: dict) -> bool:
    """True for a Zeek event. Only Zeek sets connection_info.uid (see normalize/zeek.py)."""
    return event["class_uid"] == CLASS_NETWORK_ACTIVITY and "uid" in event["connection_info"]


def _created(event: dict) -> int:
    """Process start time (epoch ms) of a launch event; the sort/search key for PIDs."""
    return event["process"]["created_time"]


class EventStore:
    def __init__(self) -> None:
        self.proc_by_guid: Dict[str, dict] = {}
        self.proc_by_pid: Dict[int, List[dict]] = {}
        self.sysnet_by_tuple: Dict[FiveTuple, List[dict]] = {}
        self.zeek_by_uid: Dict[str, dict] = {}
        self.stats: dict = {}          # ParseStats for each source, filled by from_files()

    # ---- building -------------------------------------------------------
    def add(self, event: dict) -> None:
        """Route one OCSF event into the right index(es) by its class."""
        cls = event["class_uid"]
        if cls == CLASS_PROCESS_ACTIVITY:
            proc = event["process"]
            if proc.get("uid"):
                # setdefault = first one wins if a GUID somehow appears twice.
                self.proc_by_guid.setdefault(proc["uid"], event)
            same_pid = self.proc_by_pid.setdefault(proc["pid"], [])
            same_pid.append(event)
            # Keep oldest-first so process_at() can binary-search. Python's sort is
            # stable and fast on nearly-sorted data, so this is cheap in practice.
            same_pid.sort(key=_created)
        elif cls == CLASS_NETWORK_ACTIVITY:
            if is_zeek_connection(event):
                self.zeek_by_uid.setdefault(event["connection_info"]["uid"], event)
            elif event.get("actor", {}).get("process"):
                # Sysmon network event; only useful if it names a process.
                # A LIST per key, because the same 5-tuple can recur (port reuse).
                self.sysnet_by_tuple.setdefault(endpoint_key(event), []).append(event)

    def add_all(self, events) -> "EventStore":
        """Add many events; returns self so calls can be chained."""
        for ev in events:
            self.add(ev)
        return self

    @classmethod
    def from_files(cls, sysmon_path, zeek_path) -> "EventStore":
        """Parse + normalize both log files and index everything (the usual way to build a store)."""
        # Imported here, not at module top, so importing store.py alone doesn't
        # pull in the parsers and normalizers.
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
        the most recent one created at or before that moment (handles PID reuse).

        Example: PID 900 was cmd.exe from 10:00 and notepad.exe from 10:30.
          process_at(900, 10:05) -> cmd.exe     process_at(900, 10:31) -> notepad.exe
          process_at(900, 09:00) -> None        (nothing had PID 900 yet)
        """
        events = self.proc_by_pid.get(pid, [])
        times = [_created(e) for e in events]            # sorted ascending
        # bisect_right = index just past the last start time <= time_ms,
        # so i-1 is that "most recent at or before" process (0 means none).
        i = bisect.bisect_right(times, time_ms)
        return events[i - 1] if i else None
