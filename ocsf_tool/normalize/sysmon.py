"""Sysmon dict -> OCSF event.

WHERE THIS FITS
    parsers/sysmon.py   raw JSON line  -> validated plain dict   (already checked)
    THIS FILE           plain dict     -> OCSF event dict         (field mapping)
    store.py / tree.py  OCSF events    -> indexes / process tree  (consume our output)

WHAT IT HANDLES (two Sysmon event types)
    Sysmon EventID 1  (Process Create)   -> OCSF class 1007 "Process Activity", activity "Launch"
    Sysmon EventID 3  (Network Connect)  -> OCSF class 4001 "Network Activity",  activity "Open"

DESIGN RULES (good things to be able to explain)
    1. Only emit fields we actually know. Missing data is omitted, never null/empty.
    2. Every OCSF numeric ID comes from constants.py, so there are no magic numbers here.
    3. The original record is kept verbatim in `raw_data`, so nothing is lost.
    4. Fields the parser guarantees use rec["X"] (a KeyError would mean a bug).
       Optional fields use rec.get("X") (absence is normal).

OCSF vocabulary used below
    class      = the kind of event (1007 Process Activity, 4001 Network Activity)
    activity   = what happened within the class (Launch, Open, ...)
    actor      = WHO performed the action
    process    = the process the event is ABOUT
    *_id       = integer enum, usually paired with a human-readable name string
"""
from __future__ import annotations

from ..constants import (DEVICE_TYPE_UNKNOWN, DIRECTION_INBOUND, DIRECTION_NAMES, DIRECTION_OUTBOUND,
                         FILE_TYPE_REGULAR, NETWORK_ACTIVITY_NAMES,
                         NETWORK_ACTIVITY_OPEN, NULL_GUID, PROCESS_ACTIVITY_LAUNCH,
                         PROCESS_ACTIVITY_NAMES, CATEGORY_NETWORK, CATEGORY_SYSTEM,
                         CLASS_NETWORK_ACTIVITY, CLASS_PROCESS_ACTIVITY,
                         SYSMON_NETWORK_CONNECT, SYSMON_PROCESS_CREATE)
from .common import (event_header, protocol_num, raw_json, sysmon_time_to_ms,
                     windows_basename)

# (product name, vendor name). Stored as a tuple so it can be unpacked with
# `*_PRODUCT` straight into event_header(product, vendor), which writes it to
# metadata.product.name / metadata.product.vendor_name.
_PRODUCT = ("Sysmon", "Microsoft")


# --------------------------------------------------------------------------
# Small builders for reusable OCSF objects
# --------------------------------------------------------------------------

def _file(path: str) -> dict:
    """Build an OCSF `file` object from a full executable path.

    Example: "C:\\Windows\\System32\\cmd.exe" ->
        {"path": "C:\\Windows\\System32\\cmd.exe", "name": "cmd.exe",
         "type_id": 1, "type": "Regular File"}

    OCSF requires `name` and `type_id` on a file (validate.py enforces this).
    We always report type 1 (Regular File) because an executable image is a file.

    What "regular file" means: an ordinary file on disk that holds data or code, like cmd.exe or notes.txt. The OCSF file.type_id enum has other values, such as Folder, Character Device, Named Pipe, Symbolic Link and Socket (plus Unknown and Other). These come from Unix-style file types.

Why Regular File fits here: Sysmon's Image field is the path of the executable that was launched. A process has to be started from an actual program file, so that file is a regular file, not a folder, pipe or device. The one realistic exception is a symlink to an executable. Sysmon doesn't tell us about that, so the code doesn't try to detect it.

For the interview: you could say "Sysmon doesn't report file type, so I hardcode Regular File. Executable images are regular files, and the schema requires a type_id. If the source did report types, I'd map them instead of hardcoding."
    """
    return {"path": path, "name": windows_basename(path),
            "type_id": FILE_TYPE_REGULAR, "type": "Regular File"}


def _device(rec: dict) -> dict:
    """Build the OCSF `device` object (the machine the event came from).

    OCSF requires `device` on System Activity events. Sysmon only tells us the
    hostname (`Computer`), so we cannot say whether it is a laptop, server, VM...
    type_id 0 means "Unknown", which is honest and still schema-valid.
    """
    device = {"type_id": DEVICE_TYPE_UNKNOWN}
    if rec.get("Computer"):                  # optional in the raw log
        device["hostname"] = rec["Computer"]
    return device


def _process(pid, guid, image, cmd_line=None) -> dict:
    """Build an OCSF `process` object.

    pid       OS process id. int() because logs may carry it as a string.
              Windows REUSES PIDs, so pid alone is NOT a unique identity.
    guid      Sysmon ProcessGuid. Unique per process instance; stored as `uid`.
              This is what tree.py prefers when linking child -> parent.
    image     Full path of the executable (becomes both `file` and `name`).
    cmd_line  Command line, if Sysmon logged it.
    """
    proc = {"pid": int(pid), "file": _file(image), "name": windows_basename(image)}
    # Optional fields are added only when present (design rule 1: no nulls).
    if guid:
        proc["uid"] = guid
    if cmd_line:
        proc["cmd_line"] = cmd_line
    return proc


# --------------------------------------------------------------------------
# Sysmon EventID 1: Process Create -> OCSF Process Activity (Launch)
# --------------------------------------------------------------------------

def normalize_process_create(rec: dict) -> dict:
    """Sysmon EventID 1 -> OCSF Process Activity (Launch).

    Reads: UtcTime, ProcessId, Image, ParentProcessId   (required, parser-checked)
           ProcessGuid, CommandLine, ParentProcessGuid, ParentImage,
           User, Computer                                (optional)
    """
    time_ms = sysmon_time_to_ms(rec["UtcTime"])   # "2026-11-26 10:00:05.120" -> epoch ms

    # The common envelope: category/class/activity ids and names, type_uid
    # (= class_uid*100 + activity_id), severity, time, and metadata.
    event = event_header(CLASS_PROCESS_ACTIVITY, CATEGORY_SYSTEM, PROCESS_ACTIVITY_LAUNCH,
                         PROCESS_ACTIVITY_NAMES[PROCESS_ACTIVITY_LAUNCH], time_ms, *_PRODUCT)

    # `process` = the NEW process that was just created.
    process = _process(rec["ProcessId"], rec.get("ProcessGuid"), rec["Image"], rec.get("CommandLine"))
    # For a Process Create event, "now" is when the process started. We store it
    # because store.process_at() uses created_time to decide which process owned
    # a given PID at a given moment (PID reuse).
    process["created_time"] = time_ms

    # ---- Parent process: clean up the raw values first -------------------
    # An all-zero ParentProcessGuid means "no parent known"; treat it as absent.
    parent_guid = rec.get("ParentProcessGuid")
    if parent_guid == NULL_GUID:
        parent_guid = None
    # ParentImage may be missing, empty, or "-" depending on the log source.
    parent_image = rec.get("ParentImage")
    if parent_image in (None, "", "-"):
        parent_image = None
    # ParentProcessId of 0 (or less) means a root process with no parent, so
    # no `parent_process` is created. tree.py treats that as "end of the chain".
    if int(rec["ParentProcessId"]) > 0:
        parent = {"pid": int(rec["ParentProcessId"])}      # pid is the one thing we always have
        if parent_guid:
            parent["uid"] = parent_guid                    # lets tree.py look it up exactly
        if parent_image:
            parent["file"] = _file(parent_image)
            parent["name"] = windows_basename(parent_image)
        process["parent_process"] = parent

    # ---- Actor: WHO performed the launch ---------------------------------
    # OCSF: `actor` is the entity that did the action. For "process launched",
    # that is the PARENT process, which called CreateProcess. (`process` above
    # is the child, the thing that was launched.)
    # OCSF also requires an actor to hold at least one of process/user, so we
    # never emit an empty process: it is added only when a parent exists.
    actor = {}
    if "parent_process" in process:
        actor["process"] = dict(process["parent_process"])   # copy, so later edits can't alias
    # Sysmon's `User` is the account the new process runs under; we record it
    # on the actor and on the process.
    if rec.get("User"):
        actor["user"] = {"name": rec["User"]}
        process["user"] = {"name": rec["User"]}

    # ---- Final assembly --------------------------------------------------
    event["actor"] = actor
    event["process"] = process
    event["device"] = _device(rec)
    event["raw_data"] = raw_json(rec)    # original record as a compact JSON string
    return event


# --------------------------------------------------------------------------
# Sysmon EventID 3: Network Connect -> OCSF Network Activity (Open)
# --------------------------------------------------------------------------

def normalize_network_connect(rec: dict) -> dict:
    """Sysmon EventID 3 -> OCSF Network Activity (Open).

    This is the host-side view of a connection: it knows WHICH PROCESS opened
    it. Zeek (normalize/zeek.py) sees the same connection from the network but
    has no process. correlate.py later joins the two on the 5-tuple.

    Reads: UtcTime, ProcessId, Image, SourceIp, SourcePort, DestinationIp,
           DestinationPort, Protocol                    (required, parser-checked)
           ProcessGuid, User, Initiated, Computer       (optional)
    """
    time_ms = sysmon_time_to_ms(rec["UtcTime"])
    event = event_header(CLASS_NETWORK_ACTIVITY, CATEGORY_NETWORK, NETWORK_ACTIVITY_OPEN,
                         NETWORK_ACTIVITY_NAMES[NETWORK_ACTIVITY_OPEN], time_ms, *_PRODUCT)

    # Actor = the process that opened the connection. This is the link
    # tree.py follows: connection -> process -> its parents.
    actor = {"process": _process(rec["ProcessId"], rec.get("ProcessGuid"), rec["Image"])}
    if rec.get("User"):
        actor["user"] = {"name": rec["User"]}
    event["actor"] = actor

    # The two ends of the connection (ports are cast to int for schema validity).
    event["src_endpoint"] = {"ip": rec["SourceIp"], "port": int(rec["SourcePort"])}
    event["dst_endpoint"] = {"ip": rec["DestinationIp"], "port": int(rec["DestinationPort"])}

    # Sysmon's `Initiated` says whether THIS host started the connection.
    # Missing is treated as True (outbound), the common case.
    direction = DIRECTION_OUTBOUND if rec.get("Initiated", True) else DIRECTION_INBOUND
    event["connection_info"] = {
        "protocol_name": rec["Protocol"].lower(),          # normalised so "TCP" and "tcp" match
        "protocol_num": protocol_num(rec["Protocol"]),     # IANA number (tcp=6, udp=17, ...)
        "direction_id": direction,                         # required by OCSF
        "direction": DIRECTION_NAMES[direction],
    }
    # Note: connection_info has NO `uid` here. Zeek events DO carry one, and
    # store.is_zeek_connection() relies on that to tell the two sources apart.
    event["device"] = _device(rec)
    event["raw_data"] = raw_json(rec)
    return event


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------

def normalize_sysmon(rec: dict) -> dict:
    """Dispatch a parsed Sysmon record to the right mapper by EventID.

    pipeline.py calls this for every record the parser accepted. The parser
    already drops unsupported EventIDs (counted as `ignored`), so the
    ValueError below is only a safety net for programming mistakes.
    """
    eid = rec["EventID"]
    if eid == SYSMON_PROCESS_CREATE:
        return normalize_process_create(rec)
    if eid == SYSMON_NETWORK_CONNECT:
        return normalize_network_connect(rec)
    raise ValueError(f"unsupported Sysmon EventID {eid}")
