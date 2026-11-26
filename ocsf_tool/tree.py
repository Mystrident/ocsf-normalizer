"""get_process_tree(): Zeek UID -> nested process lineage ending at the connection."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from .constants import DEFAULT_WINDOW_MS, MAX_TREE_DEPTH
from .correlate import UNCORRELATED, correlate
from .store import EventStore

DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _iso(ms: int) -> str:
    dt = datetime.fromtimestamp(ms // 1000, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms % 1000:03d}Z"


def _clean(node: dict) -> dict:
    return {k: v for k, v in node.items() if v is not None}


def _node_from_launch(event: dict) -> dict:
    p = event["process"]
    return _clean({"process": p["name"], "pid": p["pid"], "guid": p.get("uid"),
                   "path": p["file"]["path"], "cmd_line": p.get("cmd_line"),
                   "start_time": _iso(p["created_time"])})


def _node_from_actor(actor_process: dict, note: str) -> dict:
    """Used when a process connected out but we never saw it being created."""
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
    ref = launch["process"]["parent_process"]
    if ref.get("uid"):
        # A GUID is unique: if it is not in the logs, the parent is unobserved.
        # Falling back to the PID here could pick a different process that reused it.
        return store.proc_by_guid.get(ref["uid"])
    return store.process_at(ref["pid"], launch["process"]["created_time"])


def _ancestry(store: EventStore, start: dict) -> List[dict]:
    """Nodes from the process itself (index 0) up to its oldest known ancestor."""
    chain: List[dict] = []
    seen = set()
    current: Optional[dict] = start
    while current is not None:
        proc = current["process"]
        key = proc.get("uid") or (proc["pid"], proc["created_time"])
        if key in seen:
            chain[-1]["note"] = "cycle detected: ancestry loops back, stopped"
            break
        if len(chain) >= MAX_TREE_DEPTH:
            chain[-1]["note"] = f"max depth {MAX_TREE_DEPTH} reached, stopped"
            break
        seen.add(key)
        chain.append(_node_from_launch(current))
        ref = proc.get("parent_process")
        if not ref:                       # root: no parent recorded
            break
        parent = _find_parent(store, current)
        if parent is None:
            chain.append(_stub(ref))
            break
        current = parent
    return chain


def _nest(chain: List[dict], connection: dict) -> dict:
    node = dict(chain[0])
    node["network_connection"] = connection
    for ancestor in chain[1:]:
        node = {**ancestor, "children": [node]}
    return node


def _connection(zeek_event: dict) -> dict:
    src, dst, info = zeek_event["src_endpoint"], zeek_event["dst_endpoint"], zeek_event["connection_info"]
    return {"destination": f'{dst["ip"]}:{dst["port"]}', "protocol": info["protocol_name"],
            "uid": info["uid"], "source": f'{src["ip"]}:{src["port"]}',
            "time": _iso(zeek_event["time"])}


def build_process_tree(network_uid: str, store: EventStore,
                       window_ms: int = DEFAULT_WINDOW_MS) -> dict:
    zeek_event = store.zeek_by_uid.get(network_uid)
    if zeek_event is None:
        return {"network_uid": network_uid, "status": "not_found", "process_tree": None,
                "error": f"no Zeek connection with uid {network_uid!r}"}

    corr = correlate(zeek_event, store, window_ms)
    connection = _connection(zeek_event)
    if corr.status == UNCORRELATED:
        return {"network_uid": network_uid, "status": corr.status, "process_tree": None,
                "network_connection": connection, "correlation": corr.summary()}

    actor = corr.sysmon_event["actor"]["process"]
    if actor.get("uid"):
        launch = store.proc_by_guid.get(actor["uid"])
    else:
        launch = store.process_at(actor["pid"], corr.sysmon_event["time"])
    if launch is None:
        chain = [_node_from_actor(actor, "process creation event not observed")]
    else:
        chain = _ancestry(store, launch)
    return {"network_uid": network_uid, "status": corr.status,
            "process_tree": _nest(chain, connection), "correlation": corr.summary()}


@lru_cache(maxsize=1)
def default_store() -> EventStore:
    """The bundled mock dataset (override the folder with OCSF_DATA_DIR)."""
    data_dir = Path(os.environ.get("OCSF_DATA_DIR", DEFAULT_DATA_DIR))
    return EventStore.from_files(data_dir / "sysmon.jsonl", data_dir / "conn.log")


def get_process_tree(network_uid: str, store: Optional[EventStore] = None,
                     window_ms: int = DEFAULT_WINDOW_MS) -> dict:
    """The task's entry point: get_process_tree("C12345")."""
    return build_process_tree(network_uid, store or default_store(), window_ms)
