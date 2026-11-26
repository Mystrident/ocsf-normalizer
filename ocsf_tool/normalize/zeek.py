"""Zeek conn.log dict -> OCSF Network Activity (Traffic)."""
from __future__ import annotations

from ..constants import (CATEGORY_NETWORK, CLASS_NETWORK_ACTIVITY, DIRECTION_NAMES,
                         DIRECTION_UNKNOWN, NETWORK_ACTIVITY_NAMES, NETWORK_ACTIVITY_TRAFFIC)
from .common import event_header, protocol_num, raw_json, zeek_ts_to_ms

_PRODUCT = ("Zeek", "Zeek Project")


def normalize_zeek_conn(rec: dict) -> dict:
    start_ms = zeek_ts_to_ms(rec["ts"])
    event = event_header(CLASS_NETWORK_ACTIVITY, CATEGORY_NETWORK, NETWORK_ACTIVITY_TRAFFIC,
                         NETWORK_ACTIVITY_NAMES[NETWORK_ACTIVITY_TRAFFIC], start_ms, *_PRODUCT)
    event["start_time"] = start_ms
    event["src_endpoint"] = {"ip": rec["id.orig_h"], "port": int(rec["id.orig_p"])}
    event["dst_endpoint"] = {"ip": rec["id.resp_h"], "port": int(rec["id.resp_p"])}
    proto = rec["proto"].lower()
    event["connection_info"] = {
        "uid": rec["uid"],                       # the Zeek connection UID
        "protocol_name": proto,
        "protocol_num": protocol_num(proto),
        # required by OCSF; conn.log gives originator/responder, not our inbound/outbound
        "direction_id": DIRECTION_UNKNOWN,
        "direction": DIRECTION_NAMES[DIRECTION_UNKNOWN],
    }
    if rec.get("duration") is not None:
        duration_ms = int(round(rec["duration"] * 1000))
        event["duration"] = duration_ms
        event["end_time"] = start_ms + duration_ms
    traffic = {}
    if rec.get("orig_bytes") is not None:
        traffic["bytes_out"] = rec["orig_bytes"]
    if rec.get("resp_bytes") is not None:
        traffic["bytes_in"] = rec["resp_bytes"]
    if traffic:
        traffic["bytes"] = traffic.get("bytes_out", 0) + traffic.get("bytes_in", 0)
        event["traffic"] = traffic
    unmapped = {k: rec[k] for k in ("service", "conn_state") if rec.get(k) is not None}
    if unmapped:
        event["unmapped"] = unmapped
    event["raw_data"] = raw_json(rec)
    return event
