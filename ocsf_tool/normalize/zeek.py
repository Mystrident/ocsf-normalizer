"""Zeek conn.log dict -> OCSF Network Activity (Traffic).

WHERE THIS FITS
    parsers/zeek.py     conn.log TSV row -> typed dict keyed by Zeek field name
    THIS FILE           typed dict       -> OCSF event dict
    store.py            indexes the event by its Zeek UID
    correlate.py        matches it to a Sysmon event (which knows the process)

WHAT ZEEK IS
    Zeek is a network sensor. conn.log has ONE ROW PER CONNECTION, seen from the
    wire. It knows addresses, ports, bytes and timing, but NOT which process
    made the connection. Sysmon (normalize/sysmon.py) knows the process.
    Linking the two is the whole point of correlate.py.

HOW IT DIFFERS FROM THE SYSMON NETWORK EVENT
    - Activity is "Traffic" (6), a summary of a whole connection, not "Open" (1).
    - No `actor` (no process or user information).
    - `connection_info.uid` holds the Zeek UID. store.is_zeek_connection()
      uses that key to tell Zeek events apart from Sysmon ones.
    - Direction is Unknown: Zeek reports originator/responder, not our
      inbound/outbound.

Zeek field names used
    required: ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto
    optional: duration, orig_bytes, resp_bytes, service, conn_state
    ("orig" = the side that started the connection, "resp" = the side that answered)
"""
from __future__ import annotations

from ..constants import (CATEGORY_NETWORK, CLASS_NETWORK_ACTIVITY, DIRECTION_NAMES,
                         DIRECTION_UNKNOWN, NETWORK_ACTIVITY_NAMES, NETWORK_ACTIVITY_TRAFFIC)
from .common import event_header, protocol_num, raw_json, zeek_ts_to_ms

# (product name, vendor name), unpacked with `*_PRODUCT` into event_header().
_PRODUCT = ("Zeek", "Zeek Project")


def normalize_zeek_conn(rec: dict) -> dict:
    """Map one parsed conn.log row to an OCSF Network Activity (Traffic) event.

    Optional Zeek columns arrive as None when the log had "-" or "(empty)"
    (see parsers/zeek.py::_cast). Each is checked with `is not None` and the
    OCSF field is omitted if the value is missing (no nulls in the output).
    """
    # Zeek `ts` is epoch SECONDS as a float; OCSF wants integer milliseconds.
    # `ts` is the START of the connection, so it is also the event time.
    start_ms = zeek_ts_to_ms(rec["ts"])
    event = event_header(CLASS_NETWORK_ACTIVITY, CATEGORY_NETWORK, NETWORK_ACTIVITY_TRAFFIC,
                         NETWORK_ACTIVITY_NAMES[NETWORK_ACTIVITY_TRAFFIC], start_ms, *_PRODUCT)
    event["start_time"] = start_ms

    # The two ends of the connection. orig = who started it, resp = who answered.
    # These form 4/5 of the 5-tuple that correlate.py matches on.
    event["src_endpoint"] = {"ip": rec["id.orig_h"], "port": int(rec["id.orig_p"])}
    event["dst_endpoint"] = {"ip": rec["id.resp_h"], "port": int(rec["id.resp_p"])}

    # Lowercased so "TCP" and "tcp" compare equal. This is the 5th element of
    # the 5-tuple, and it must be formatted exactly like the Sysmon side.
    proto = rec["proto"].lower()
    event["connection_info"] = {
        "uid": rec["uid"],                       # the Zeek connection UID (what get_process_tree() takes)
        "protocol_name": proto,
        "protocol_num": protocol_num(proto),     # IANA number; unknown names map to 99
        # required by OCSF; conn.log gives originator/responder, not our inbound/outbound
        "direction_id": DIRECTION_UNKNOWN,
        "direction": DIRECTION_NAMES[DIRECTION_UNKNOWN],
    }

    # ---- Timing (optional: Zeek leaves `duration` unset for some rows) ----
    # `is not None`, not truthiness, because a duration of 0.0 is valid.
    if rec.get("duration") is not None:
        duration_ms = int(round(rec["duration"] * 1000))   # seconds (float) -> ms (int)
        event["duration"] = duration_ms
        event["end_time"] = start_ms + duration_ms

    # ---- Traffic volume (optional) ----------------------------------------
    # orig_bytes = bytes sent by the originator   -> OCSF bytes_out
    # resp_bytes = bytes sent by the responder    -> OCSF bytes_in
    # (direction is from the originator's point of view)
    traffic = {}
    if rec.get("orig_bytes") is not None:
        traffic["bytes_out"] = rec["orig_bytes"]
    if rec.get("resp_bytes") is not None:
        traffic["bytes_in"] = rec["resp_bytes"]
    if traffic:
        # Total = whichever sides we have; a missing side counts as 0.
        traffic["bytes"] = traffic.get("bytes_out", 0) + traffic.get("bytes_in", 0)
        event["traffic"] = traffic

    # ---- Fields with no OCSF home -----------------------------------------
    # Zeek's `service` (e.g. "http") and `conn_state` (e.g. "SF") have no
    # attribute in this class, so they go in OCSF's catch-all `unmapped` object
    # instead of being dropped.
    unmapped = {k: rec[k] for k in ("service", "conn_state") if rec.get(k) is not None}
    if unmapped:
        event["unmapped"] = unmapped

    event["raw_data"] = raw_json(rec)    # original row as a compact JSON string
    return event
