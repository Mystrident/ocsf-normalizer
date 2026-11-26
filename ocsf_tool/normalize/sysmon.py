"""Sysmon dict -> OCSF event."""
from __future__ import annotations

from ..constants import (DEVICE_TYPE_UNKNOWN, DIRECTION_INBOUND, DIRECTION_NAMES, DIRECTION_OUTBOUND,
                         FILE_TYPE_REGULAR, NETWORK_ACTIVITY_NAMES,
                         NETWORK_ACTIVITY_OPEN, NULL_GUID, PROCESS_ACTIVITY_LAUNCH,
                         PROCESS_ACTIVITY_NAMES, CATEGORY_NETWORK, CATEGORY_SYSTEM,
                         CLASS_NETWORK_ACTIVITY, CLASS_PROCESS_ACTIVITY,
                         SYSMON_NETWORK_CONNECT, SYSMON_PROCESS_CREATE)
from .common import (event_header, protocol_num, raw_json, sysmon_time_to_ms,
                     windows_basename)

_PRODUCT = ("Sysmon", "Microsoft")


def _file(path: str) -> dict:
    return {"path": path, "name": windows_basename(path),
            "type_id": FILE_TYPE_REGULAR, "type": "Regular File"}


def _device(rec: dict) -> dict:
    """OCSF requires `device` on System Activity events; type_id 0 = Unknown."""
    device = {"type_id": DEVICE_TYPE_UNKNOWN}
    if rec.get("Computer"):
        device["hostname"] = rec["Computer"]
    return device


def _process(pid, guid, image, cmd_line=None) -> dict:
    proc = {"pid": int(pid), "file": _file(image), "name": windows_basename(image)}
    if guid:
        proc["uid"] = guid
    if cmd_line:
        proc["cmd_line"] = cmd_line
    return proc


def normalize_process_create(rec: dict) -> dict:
    """Sysmon EventID 1 -> OCSF Process Activity (Launch)."""
    time_ms = sysmon_time_to_ms(rec["UtcTime"])
    event = event_header(CLASS_PROCESS_ACTIVITY, CATEGORY_SYSTEM, PROCESS_ACTIVITY_LAUNCH,
                         PROCESS_ACTIVITY_NAMES[PROCESS_ACTIVITY_LAUNCH], time_ms, *_PRODUCT)

    process = _process(rec["ProcessId"], rec.get("ProcessGuid"), rec["Image"], rec.get("CommandLine"))
    process["created_time"] = time_ms

    parent_guid = rec.get("ParentProcessGuid")
    if parent_guid == NULL_GUID:
        parent_guid = None
    parent_image = rec.get("ParentImage")
    if parent_image in (None, "", "-"):
        parent_image = None
    if int(rec["ParentProcessId"]) > 0:
        parent = {"pid": int(rec["ParentProcessId"])}
        if parent_guid:
            parent["uid"] = parent_guid
        if parent_image:
            parent["file"] = _file(parent_image)
            parent["name"] = windows_basename(parent_image)
        process["parent_process"] = parent

    # OCSF Process Activity: actor = the process that performed the launch.
    # OCSF: `actor` needs at least one of process/user, so an empty process is omitted.
    actor = {}
    if "parent_process" in process:
        actor["process"] = dict(process["parent_process"])
    if rec.get("User"):
        actor["user"] = {"name": rec["User"]}
        process["user"] = {"name": rec["User"]}

    event["actor"] = actor
    event["process"] = process
    event["device"] = _device(rec)
    event["raw_data"] = raw_json(rec)
    return event


def normalize_network_connect(rec: dict) -> dict:
    """Sysmon EventID 3 -> OCSF Network Activity (Open)."""
    time_ms = sysmon_time_to_ms(rec["UtcTime"])
    event = event_header(CLASS_NETWORK_ACTIVITY, CATEGORY_NETWORK, NETWORK_ACTIVITY_OPEN,
                         NETWORK_ACTIVITY_NAMES[NETWORK_ACTIVITY_OPEN], time_ms, *_PRODUCT)

    actor = {"process": _process(rec["ProcessId"], rec.get("ProcessGuid"), rec["Image"])}
    if rec.get("User"):
        actor["user"] = {"name": rec["User"]}
    event["actor"] = actor

    event["src_endpoint"] = {"ip": rec["SourceIp"], "port": int(rec["SourcePort"])}
    event["dst_endpoint"] = {"ip": rec["DestinationIp"], "port": int(rec["DestinationPort"])}
    direction = DIRECTION_OUTBOUND if rec.get("Initiated", True) else DIRECTION_INBOUND
    event["connection_info"] = {
        "protocol_name": rec["Protocol"].lower(),
        "protocol_num": protocol_num(rec["Protocol"]),
        "direction_id": direction,
        "direction": DIRECTION_NAMES[direction],
    }
    event["device"] = _device(rec)
    event["raw_data"] = raw_json(rec)
    return event


def normalize_sysmon(rec: dict) -> dict:
    eid = rec["EventID"]
    if eid == SYSMON_PROCESS_CREATE:
        return normalize_process_create(rec)
    if eid == SYSMON_NETWORK_CONNECT:
        return normalize_network_connect(rec)
    raise ValueError(f"unsupported Sysmon EventID {eid}")
