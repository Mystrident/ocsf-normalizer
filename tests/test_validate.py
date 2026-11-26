import copy

import pytest

from ocsf_tool.pipeline import normalize_sysmon_file, normalize_zeek_file
from ocsf_tool.validate import validate_event


@pytest.fixture(scope="module")
def events(sysmon_path, zeek_path):
    return normalize_sysmon_file(sysmon_path)[0] + normalize_zeek_file(zeek_path)[0]


def test_every_dataset_event_is_valid(events):
    assert len(events) == 17
    for ev in events:
        assert validate_event(ev) == [], ev["type_name"]


def _first(events, class_uid, pred=lambda e: True):
    return copy.deepcopy(next(e for e in events if e["class_uid"] == class_uid and pred(e)))


def test_missing_required_dst_endpoint_is_reported(events):
    ev = _first(events, 4001)
    del ev["dst_endpoint"]
    assert any("dst_endpoint" in p for p in validate_event(ev))


def test_missing_file_type_id_is_reported(events):
    ev = _first(events, 1007)
    del ev["process"]["file"]["type_id"]
    assert any("type_id" in p for p in validate_event(ev))


def test_system_activity_requires_actor_and_device(events):
    ev = _first(events, 1007)
    del ev["actor"], ev["device"]
    problems = " ".join(validate_event(ev))
    assert "actor" in problems and "device" in problems


def test_actor_must_have_process_or_user(events):
    ev = _first(events, 1007)
    ev["actor"] = {}
    assert validate_event(ev)


def test_connection_info_requires_direction_id(events):
    ev = _first(events, 4001, lambda e: "uid" in e["connection_info"])
    del ev["connection_info"]["direction_id"]
    assert any("direction_id" in p for p in validate_event(ev))


def test_bad_enum_port_and_type_uid_are_reported(events):
    ev = _first(events, 4001)
    ev["activity_id"] = 42
    assert validate_event(ev)
    ev = _first(events, 4001)
    ev["src_endpoint"]["port"] = 70000
    assert any("port" in p for p in validate_event(ev))
    ev = _first(events, 4001)
    ev["type_uid"] += 1
    assert any("type_uid" in p for p in validate_event(ev))


def test_unknown_class_is_rejected():
    assert validate_event({"class_uid": 9999}) == ["unsupported class_uid 9999"]
