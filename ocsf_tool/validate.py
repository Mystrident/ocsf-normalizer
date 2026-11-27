"""Validate emitted events against the OCSF 1.3.0 rules for the classes we produce.

The rules below (required attributes, enum values, "at least one of"
constraints) were taken from the official schema, https://github.com/ocsf/ocsf-schema
at tag v1.3.0. `tools/check_against_ocsf_schema.py` re-checks emitted events
directly against a clone of that repository.

HOW IT WORKS
    We hand-write a small JSON Schema for each OCSF object we emit (file, process,
    actor, endpoint, ...) and compose them into one schema per event class. The
    `jsonschema` library then reports every rule that is broken.

    This is a SUBSET of OCSF: only the attributes and rules for the two classes
    we produce (1007 Process Activity, 4001 Network Activity). Extra attributes
    we don't list are allowed; the ones we do list are type-checked.

    Schema shapes used:
      "required": [...]       every listed key must exist
      "anyOf": [{"required":[a]}, {"required":[b]}]   at least ONE of a, b must exist
      "enum": [...]           value must be one of these
"""
from __future__ import annotations

from typing import List

from jsonschema import Draft7Validator

from .constants import CLASS_NETWORK_ACTIVITY, CLASS_PROCESS_ACTIVITY, OCSF_VERSION

# Shorthand building blocks.
S = {"type": "string"}
I = {"type": "integer"}
PORT = {"type": "integer", "minimum": 0, "maximum": 65535}


def _obj(props, required=(), at_least_one=()):
    """Build a JSON Schema for an OCSF object.

    props         allowed attributes and their types
    required      attributes that MUST be present
    at_least_one  OCSF "at least one of" constraint: any one of these satisfies it
    """
    schema = {"type": "object", "properties": props, "required": list(required)}
    if at_least_one:
        schema["anyOf"] = [{"required": [k]} for k in at_least_one]
    return schema


def _enum(*values):
    """An integer that must be one of the OCSF-defined enum values."""
    return {"type": "integer", "enum": list(values)}


# ---- Reusable OCSF objects ------------------------------------------------
FILE = _obj({"name": S, "path": S, "type_id": _enum(0, 1, 2, 3, 4, 5, 6, 7, 99), "type": S},
            required=["name", "type_id"])
USER = _obj({"name": S, "uid": S}, at_least_one=["name", "uid", "account"])
# A process and its parent share the same attributes.
_PROCESS_PROPS = {"pid": I, "uid": S, "name": S, "file": FILE, "cmd_line": S,
                  "created_time": I, "user": USER}
# OCSF: a process needs at least a pid or a uid (GUID) to be identifiable.
PARENT_PROCESS = _obj(_PROCESS_PROPS, at_least_one=["pid", "uid"])
PROCESS = _obj({**_PROCESS_PROPS, "parent_process": PARENT_PROCESS}, at_least_one=["pid", "uid"])
# The actor must identify itself somehow (this is why normalize/sysmon.py never emits an empty actor).
ACTOR = _obj({"process": PROCESS, "user": USER},
             at_least_one=["process", "user", "invoked_by", "session", "app_name", "app_uid"])
ENDPOINT = _obj({"ip": S, "port": PORT, "hostname": S},
                at_least_one=["ip", "uid", "name", "hostname", "svc_name",
                              "instance_uid", "interface_uid", "interface_name"])
CONNECTION_INFO = _obj({"uid": S, "protocol_name": S, "protocol_num": I,
                        "direction_id": _enum(0, 1, 2, 3, 99), "direction": S},
                       required=["direction_id"])
TRAFFIC = _obj({"bytes": I, "bytes_in": I, "bytes_out": I})
DEVICE = _obj({"type_id": I, "hostname": S}, required=["type_id"])
METADATA = _obj({"version": S, "product": _obj({"name": S, "vendor_name": S}, required=["vendor_name"])},
                required=["product", "version"])

# ---- Attributes every event class has -------------------------------------
_BASE_PROPS = {
    "category_uid": I, "category_name": S, "class_uid": I, "class_name": S,
    "activity_id": I, "activity_name": S, "type_uid": I, "type_name": S,
    "severity_id": _enum(0, 1, 2, 3, 4, 5, 6, 99), "severity": S,
    "time": I, "metadata": METADATA, "raw_data": S, "unmapped": {"type": "object"},
}
_BASE_REQUIRED = ["category_uid", "class_uid", "activity_id", "type_uid", "severity_id", "time", "metadata"]

# ---- One full schema per event class ---------------------------------------
# {**_BASE_PROPS, "category_uid": {"const": 1}, ...} copies the base attributes
# and OVERRIDES a few with stricter rules: "const" pins the exact category/class,
# so a process event that claims class 4001 would fail.
SCHEMAS = {
    CLASS_PROCESS_ACTIVITY: _obj(
        {**_BASE_PROPS, "category_uid": {"const": 1}, "class_uid": {"const": 1007},
         "activity_id": _enum(0, 1, 2, 3, 4, 5, 99),
         "actor": ACTOR, "process": PROCESS, "device": DEVICE},
        required=_BASE_REQUIRED + ["actor", "device", "process"]),
    CLASS_NETWORK_ACTIVITY: _obj(
        {**_BASE_PROPS, "category_uid": {"const": 4}, "class_uid": {"const": 4001},
         "activity_id": _enum(0, 1, 2, 3, 4, 5, 6, 7, 99),
         "actor": ACTOR, "device": DEVICE, "src_endpoint": ENDPOINT, "dst_endpoint": ENDPOINT,
         "connection_info": CONNECTION_INFO, "traffic": TRAFFIC,
         "start_time": I, "end_time": I, "duration": I},
        required=_BASE_REQUIRED + ["dst_endpoint"]),
}
# Build each validator once at import time and reuse it.
_VALIDATORS = {uid: Draft7Validator(schema) for uid, schema in SCHEMAS.items()}


def validate_event(event: dict) -> List[str]:
    """Return a list of human-readable problems (empty list = valid)."""
    # Pick the schema by class; we can only validate classes we produce.
    validator = _VALIDATORS.get(event.get("class_uid"))
    if validator is None:
        return [f"unsupported class_uid {event.get('class_uid')!r}"]
    problems = []
    # iter_errors yields EVERY violation (not just the first); sorted by path for stable output.
    for err in sorted(validator.iter_errors(event), key=lambda e: list(map(str, e.path))):
        where = ".".join(map(str, err.path)) or "<event>"     # e.g. "process.file.type_id"
        problems.append(f"{where}: {err.message}")
    # Two cross-field rules JSON Schema can't express. They run only when the
    # schema check passed, because they read keys that must exist by then.
    if not problems and event["type_uid"] != event["class_uid"] * 100 + event["activity_id"]:
        problems.append("type_uid: must equal class_uid * 100 + activity_id")
    if not problems and event["metadata"]["version"] != OCSF_VERSION:
        problems.append(f"metadata.version: expected {OCSF_VERSION}")
    return problems
