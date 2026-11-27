"""Tests for validate.py.

Pattern: take a known-good event from the dataset, BREAK one thing, and check
validate_event() reports it. This proves the validator actually catches errors
(a validator that always returns [] would still pass the first test).
"""
import copy

import pytest

from ocsf_tool.pipeline import normalize_sysmon_file, normalize_zeek_file
from ocsf_tool.validate import validate_event


@pytest.fixture(scope="module")
def events(sysmon_path, zeek_path):
    # All normalized events from both dataset files (11 Sysmon + 6 Zeek).
    return normalize_sysmon_file(sysmon_path)[0] + normalize_zeek_file(zeek_path)[0]


def test_every_dataset_event_is_valid(events):
    assert len(events) == 17
    for ev in events:
        assert validate_event(ev) == [], ev["type_name"]


def _first(events, class_uid, pred=lambda e: True):
    """A DEEP COPY of the first event of a class (so a test can break it without affecting others)."""
    return copy.deepcopy(next(e for e in events if e["class_uid"] == class_uid and pred(e)))


def test_missing_required_dst_endpoint_is_reported(events):
    ev = _first(events, 4001)
    del ev["dst_endpoint"]                       # required for Network Activity
    assert any("dst_endpoint" in p for p in validate_event(ev))


def test_missing_file_type_id_is_reported(events):
    ev = _first(events, 1007)
    del ev["process"]["file"]["type_id"]         # required on every OCSF file object
    assert any("type_id" in p for p in validate_event(ev))


def test_system_activity_requires_actor_and_device(events):
    ev = _first(events, 1007)
    del ev["actor"], ev["device"]
    problems = " ".join(validate_event(ev))
    assert "actor" in problems and "device" in problems     # both are reported, not just the first


def test_actor_must_have_process_or_user(events):
    # The "at least one of" rule: an empty actor is invalid.
    ev = _first(events, 1007)
    ev["actor"] = {}
    assert validate_event(ev)


def test_connection_info_requires_direction_id(events):
    # Pick a Zeek event (it has connection_info.uid) and remove the required direction_id.
    ev = _first(events, 4001, lambda e: "uid" in e["connection_info"])
    del ev["connection_info"]["direction_id"]
    assert any("direction_id" in p for p in validate_event(ev))


def test_bad_enum_port_and_type_uid_are_reported(events):
    ev = _first(events, 4001)
    ev["activity_id"] = 42                       # not a valid Network Activity enum value
    assert validate_event(ev)
    ev = _first(events, 4001)
    ev["src_endpoint"]["port"] = 70000           # ports max out at 65535
    assert any("port" in p for p in validate_event(ev))
    ev = _first(events, 4001)
    ev["type_uid"] += 1                          # breaks type_uid = class_uid * 100 + activity_id
    assert any("type_uid" in p for p in validate_event(ev))


def test_unknown_class_is_rejected():
    # We only know two classes, so anything else is reported rather than silently accepted.
    assert validate_event({"class_uid": 9999}) == ["unsupported class_uid 9999"]
