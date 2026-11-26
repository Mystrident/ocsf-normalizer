"""Helpers shared by the normalizers."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from ..constants import (CATEGORY_NAMES, CLASS_NAMES, OCSF_VERSION,
                         PROTOCOL_NUMBERS, SEVERITY_INFORMATIONAL)


def sysmon_time_to_ms(utc_time: str) -> int:
    """'2026-11-26 10:00:05.120' (UTC, fraction optional) -> epoch milliseconds."""
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in utc_time else "%Y-%m-%d %H:%M:%S"
    dt = datetime.strptime(utc_time, fmt).replace(tzinfo=timezone.utc)
    return int(round(dt.timestamp() * 1000))


def zeek_ts_to_ms(ts: float) -> int:
    return int(round(ts * 1000))


def windows_basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def protocol_num(name: str) -> int:
    return PROTOCOL_NUMBERS.get(name.lower(), 99)


def event_header(class_uid: int, category_uid: int, activity_id: int,
                 activity_name: str, time_ms: int, product: str, vendor: str) -> dict:
    """The attributes every OCSF event carries."""
    class_name = CLASS_NAMES[class_uid]
    return {
        "category_uid": category_uid,
        "category_name": CATEGORY_NAMES[category_uid],
        "class_uid": class_uid,
        "class_name": class_name,
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id,
        "type_name": f"{class_name}: {activity_name}",
        "severity_id": SEVERITY_INFORMATIONAL,
        "severity": "Informational",
        "time": time_ms,
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": product, "vendor_name": vendor},
        },
    }


def raw_json(raw: dict) -> str:
    """OCSF raw_data is a string holding the original record."""
    return json.dumps(raw, separators=(",", ":"), sort_keys=True)
