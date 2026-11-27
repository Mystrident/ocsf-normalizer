"""get_process_tree(): Zeek UID -> nested process lineage ending at the connection.

THE ALGORITHM (build_process_tree, the main function, read it top to bottom)
    1. Look up the Zeek connection by UID.                    (store.zeek_by_uid)
    2. correlate(): find the Sysmon network event behind it.  (5-tuple + time window)
    3. That event's actor is the process that made the connection.
    4. Find that process's launch event, then walk UP the parents (_ancestry).
    5. Nest the chain: oldest ancestor on the outside, the process as the leaf,
       with the network connection attached to the leaf (_nest).

OUTPUT SHAPE (matched case)
    explorer.exe
      children: [ cmd.exe
        children: [ powershell.exe
          network_connection: {destination, protocol, uid, source, time} ] ]

EVERY RESULT HAS A `status`
    matched / ambiguous  -> a process_tree is returned
    uncorrelated         -> process_tree is None, but the connection is still reported
    not_found            -> no such Zeek UID

EDGE CASES THIS FILE HANDLES (each has a test in tests/test_tree.py)
    PID reuse, a parent never seen in the logs, a process that connected without
    a creation event, a cycle in the ancestry, and a runaway-deep chain.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from .constants import DEFAULT_WINDOW_MS, MAX_TREE_DEPTH
from .correlate import UNCORRELATED, correlate
from .store import EventStore

# <project root>/data, found relative to this file so it works from any working directory.
DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _iso(ms: int) -> str:
    """Epoch milliseconds -> ISO 8601 UTC text, e.g. 2026-11-26T10:00:05.120Z."""
    dt = datetime.fromtimestamp(ms // 1000, tz=timezone.utc)      # whole seconds
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms % 1000:03d}Z"  # then the 3-digit ms part


def _clean(node: dict) -> dict:
    """Drop keys whose value is None, so the output has no null noise."""
    return {k: v for k, v in node.items() if v is not None}


def _node_from_launch(event: dict) -> dict:
    """A tree node for a process we saw being created (full details available)."""
    p = event["process"]
    return _clean({"process": p["name"], "pid": p["pid"], "guid": p.get("uid"),
                   "path": p["file"]["path"], "cmd_line": p.get("cmd_line"),
                   "start_time": _iso(p["created_time"])})


def _node_from_actor(actor_process: dict, note: str) -> dict:
    """Used when a process connected out but we never saw it being created."""
    # Only what the network event itself told us; flagged with a note.
    return _clean({"process": actor_process.get("name"), "pid": actor_process["pid"],
                   "guid": actor_process.get("uid"),
                   "path": actor_process.get("file", {}).get("path"), "note": note})


def _stub(parent_ref: dict) -> dict:
    """Placeholder for a parent that the logs never show."""
    node = {"process": None, "pid": parent_ref["pid"]}   # "process" stays, as null
    if parent_ref.get("uid"):
        node["guid"] = parent_ref["uid"]
    node["note"] = "parent process not observed in logs"
    return node


def _find_parent(store: EventStore, launch: dict) -> Optional[dict]:
    """Locate the launch event of `launch`'s parent, or None if it was never logged."""
    ref = launch["process"]["parent_process"]
    if ref.get("uid"):
        # A GUID is unique: if it is not in the logs, the parent is unobserved.
        # Falling back to the PID here could pick a different process that reused it.
        return store.proc_by_guid.get(ref["uid"])
    # No GUID: best effort. Take whoever held that PID at the moment the child started.
    return store.process_at(ref["pid"], launch["process"]["created_time"])


def _ancestry(store: EventStore, start: dict) -> List[dict]:
    """Nodes from the process itself (index 0) up to its oldest known ancestor."""
    chain: List[dict] = []
    seen = set()                       # identities already visited, to detect loops
    current: Optional[dict] = start
    while current is not None:
        proc = current["process"]
        # Identity = GUID if there is one, else (pid, start time) since a PID alone can repeat.
        key = proc.get("uid") or (proc["pid"], proc["created_time"])
        if key in seen:
            # We came back to a process we already visited: corrupt data. Stop, and
            # flag the last node added instead of looping forever.
            chain[-1]["note"] = "cycle detected: ancestry loops back, stopped"
            break
        if len(chain) >= MAX_TREE_DEPTH:
            # Second safety stop: absurdly deep chains are cut off at 64.
            chain[-1]["note"] = f"max depth {MAX_TREE_DEPTH} reached, stopped"
            break
        seen.add(key)
        chain.append(_node_from_launch(current))
        ref = proc.get("parent_process")
        if not ref:                       # root: no parent recorded
            break
        parent = _find_parent(store, current)
        if parent is None:
            chain.append(_stub(ref))      # parent exists but was never logged: add a placeholder
            break
        current = parent                  # climb one level and repeat
    return chain


def _nest(chain: List[dict], connection: dict) -> dict:
    """Turn the flat chain [process, parent, grandparent, ...] into a nested tree.

    Start at the process (the leaf), attach the connection, then wrap it in each
    ancestor in turn, so the OLDEST ancestor ends up as the root of the result.
    """
    node = dict(chain[0])                       # copy so we never mutate the chain
    node["network_connection"] = connection
    for ancestor in chain[1:]:
        node = {**ancestor, "children": [node]}
    return node


def _connection(zeek_event: dict) -> dict:
    """The connection details shown on the leaf node (from the Zeek event)."""
    src, dst, info = zeek_event["src_endpoint"], zeek_event["dst_endpoint"], zeek_event["connection_info"]
    return {"destination": f'{dst["ip"]}:{dst["port"]}', "protocol": info["protocol_name"],
            "uid": info["uid"], "source": f'{src["ip"]}:{src["port"]}',
            "time": _iso(zeek_event["time"])}


def build_process_tree(network_uid: str, store: EventStore,
                       window_ms: int = DEFAULT_WINDOW_MS) -> dict:
    """The core function: Zeek UID -> result dict (see module docstring for the shape)."""
    # Step 1: the connection must exist.
    zeek_event = store.zeek_by_uid.get(network_uid)
    if zeek_event is None:
        return {"network_uid": network_uid, "status": "not_found", "process_tree": None,
                "error": f"no Zeek connection with uid {network_uid!r}"}

    # Step 2: which Sysmon event explains it?
    corr = correlate(zeek_event, store, window_ms)
    connection = _connection(zeek_event)
    if corr.status == UNCORRELATED:
        # No process to report, but still return the connection and the reason why.
        return {"network_uid": network_uid, "status": corr.status, "process_tree": None,
                "network_connection": connection, "correlation": corr.summary()}

    # Step 3: the process that opened the connection.
    actor = corr.sysmon_event["actor"]["process"]
    # Step 4a: find its launch event: by GUID if known, else by PID at that moment.
    if actor.get("uid"):
        launch = store.proc_by_guid.get(actor["uid"])
    else:
        launch = store.process_at(actor["pid"], corr.sysmon_event["time"])
    if launch is None:
        # It connected, but its creation was never logged: one-node chain, flagged.
        chain = [_node_from_actor(actor, "process creation event not observed")]
    else:
        # Step 4b: walk up the parents.
        chain = _ancestry(store, launch)
    # Step 5: nest and return, including how sure the match was.
    return {"network_uid": network_uid, "status": corr.status,
            "process_tree": _nest(chain, connection), "correlation": corr.summary()}


@lru_cache(maxsize=1)
def default_store() -> EventStore:
    """The bundled mock dataset (override the folder with OCSF_DATA_DIR).

    lru_cache(maxsize=1) = load and index the files once, then reuse that store
    on later calls.
    """
    data_dir = Path(os.environ.get("OCSF_DATA_DIR", DEFAULT_DATA_DIR))
    return EventStore.from_files(data_dir / "sysmon.jsonl", data_dir / "conn.log")


def get_process_tree(network_uid: str, store: Optional[EventStore] = None,
                     window_ms: int = DEFAULT_WINDOW_MS) -> dict:
    """The task's entry point: get_process_tree("C12345")."""
    return build_process_tree(network_uid, store or default_store(), window_ms)
