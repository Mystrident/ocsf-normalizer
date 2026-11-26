import json

import pytest

from ocsf_tool.normalize.sysmon import normalize_sysmon
from ocsf_tool.normalize.zeek import normalize_zeek_conn
from ocsf_tool.parsers.sysmon import parse_sysmon_file
from ocsf_tool.parsers.zeek import parse_zeek_file

BASE_REQUIRED = {
    "category_uid": int, "class_uid": int, "activity_id": int, "type_uid": int,
    "severity_id": int, "time": int, "metadata": dict,
}


def assert_base(ev):
    for key, typ in BASE_REQUIRED.items():
        assert isinstance(ev[key], typ), key
    assert ev["type_uid"] == ev["class_uid"] * 100 + ev["activity_id"]
    assert ev["metadata"]["version"] == "1.3.0"
    assert ev["metadata"]["product"]["name"]
    assert ev["time"] > 1_700_000_000_000          # epoch milliseconds, not seconds
    json.dumps(ev)                                 # must be JSON serializable
    assert isinstance(json.loads(ev["raw_data"]), dict)


@pytest.fixture(scope="module")
def sysmon_events(sysmon_path):
    records, _ = parse_sysmon_file(sysmon_path)
    return [normalize_sysmon(r) for r in records]


@pytest.fixture(scope="module")
def zeek_events(zeek_path):
    records, _ = parse_zeek_file(zeek_path)
    return [normalize_zeek_conn(r) for r in records]


def test_every_event_has_valid_base_structure(sysmon_events, zeek_events):
    assert len(sysmon_events) == 11 and len(zeek_events) == 6
    for ev in sysmon_events + zeek_events:
        assert_base(ev)


def test_process_activity_mapping(sysmon_events):
    ps = next(e for e in sysmon_events
              if e["class_uid"] == 1007 and e["process"]["pid"] == 1234)
    assert (ps["category_uid"], ps["activity_id"], ps["type_uid"]) == (1, 1, 100701)
    assert ps["process"]["name"] == "powershell.exe"
    assert ps["process"]["file"]["path"].endswith("powershell.exe")
    assert ps["process"]["cmd_line"] == "powershell.exe -nop -w hidden"
    assert ps["process"]["uid"].startswith("{")
    assert ps["process"]["parent_process"]["pid"] == 900
    assert ps["process"]["parent_process"]["name"] == "cmd.exe"
    assert ps["actor"]["process"]["pid"] == 900       # actor = the launcher
    assert ps["actor"]["user"]["name"] == "CORP\\alice"
    assert ps["device"]["hostname"] == "WS01"
    assert ps["time"] == ps["process"]["created_time"]


def test_root_process_has_no_parent(sysmon_events):
    explorer = next(e for e in sysmon_events
                    if e["class_uid"] == 1007 and e["process"]["pid"] == 500)
    assert "parent_process" not in explorer["process"]
    assert "process" not in explorer["actor"]           # no empty actor.process (OCSF: actor needs process or user)
    assert explorer["actor"]["user"]["name"]


def test_sysmon_network_activity_mapping(sysmon_events):
    net = next(e for e in sysmon_events
               if e["class_uid"] == 4001 and e["actor"]["process"]["pid"] == 1234)
    assert (net["category_uid"], net["activity_id"], net["type_uid"]) == (4, 1, 400101)
    assert net["src_endpoint"] == {"ip": "192.168.1.10", "port": 51520}
    assert net["dst_endpoint"] == {"ip": "8.8.8.8", "port": 443}
    assert net["connection_info"]["protocol_name"] == "tcp"
    assert net["connection_info"]["protocol_num"] == 6
    assert net["connection_info"]["direction_id"] == 2
    assert "uid" not in net["connection_info"]        # Sysmon has no Zeek UID


def test_zeek_mapping(zeek_events):
    ev = next(e for e in zeek_events if e["connection_info"]["uid"] == "C12345")
    assert (ev["class_uid"], ev["activity_id"], ev["type_uid"]) == (4001, 6, 400106)
    assert ev["src_endpoint"] == {"ip": "192.168.1.10", "port": 51520}
    assert ev["dst_endpoint"] == {"ip": "8.8.8.8", "port": 443}
    assert ev["connection_info"]["protocol_name"] == "tcp"
    assert ev["duration"] == 1520 and ev["end_time"] == ev["start_time"] + 1520
    assert ev["traffic"] == {"bytes_out": 517, "bytes_in": 4020, "bytes": 4537}
    assert ev["time"] == 1795687209200


def test_zeek_udp_protocol_number(zeek_events):
    ev = next(e for e in zeek_events if e["connection_info"]["uid"] == "C55555")
    assert ev["connection_info"]["protocol_num"] == 17


def test_sysmon_and_zeek_share_the_same_endpoint_shape(sysmon_events, zeek_events):
    s = next(e for e in sysmon_events if e["class_uid"] == 4001)
    z = zeek_events[0]
    for key in ("src_endpoint", "dst_endpoint", "connection_info"):
        assert key in s and key in z
    assert set(s["src_endpoint"]) == set(z["src_endpoint"]) == {"ip", "port"}


def test_unsupported_sysmon_event_raises():
    with pytest.raises(ValueError):
        normalize_sysmon({"EventID": 11})


def test_sysmon_time_without_fraction():
    from ocsf_tool.normalize.common import sysmon_time_to_ms
    assert sysmon_time_to_ms("2026-11-26 10:00:09") == 1795687209000
    assert sysmon_time_to_ms("2026-11-26 10:00:09.250") == 1795687209250
