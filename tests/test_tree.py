import json
from pathlib import Path

import pytest

from ocsf_tool import get_process_tree
from ocsf_tool.store import EventStore
from ocsf_tool.tree import build_process_tree

from helpers import ZERO, connect, launch, lineage, make_store, zeek

EXPECTED = Path(__file__).parent / "expected"


@pytest.fixture(scope="module")
def store(sysmon_path, zeek_path):
    return EventStore.from_files(sysmon_path, zeek_path)


def test_default_entry_point_matches_task_sheet_shape():
    r = get_process_tree("C12345")                       # single-argument form from the PDF
    assert r["network_uid"] == "C12345"
    root = r["process_tree"]
    assert (root["process"], root["pid"]) == ("explorer.exe", 500)
    cmd = root["children"][0]
    assert (cmd["process"], cmd["pid"]) == ("cmd.exe", 900)
    ps = cmd["children"][0]
    assert (ps["process"], ps["pid"]) == ("powershell.exe", 1234)
    conn = ps["network_connection"]
    assert (conn["destination"], conn["protocol"], conn["uid"]) == ("8.8.8.8:443", "tcp", "C12345")
    assert "children" not in ps                          # the process is the leaf


def test_golden_output_for_c12345(store):
    expected = json.loads((EXPECTED / "C12345.json").read_text(encoding="utf-8"))
    assert build_process_tree("C12345", store) == expected


def test_scenario_b_chrome_not_powershell(store):
    r = build_process_tree("C67890", store)
    assert lineage(r["process_tree"]) == ["explorer.exe", "chrome.exe"]


def test_scenario_c_pid_reuse_resolved_by_guid(store):
    updater = build_process_tree("C22222", store)
    assert lineage(updater["process_tree"]) == ["explorer.exe", "notepad.exe", "updater.exe"]
    assert lineage(build_process_tree("C12345", store)["process_tree"])[1] == "cmd.exe"


def test_scenario_d_orphan_gets_stub_parent(store):
    root = build_process_tree("C77777", store)["process_tree"]
    assert root["process"] is None and root["pid"] == 2500
    assert "not observed" in root["note"]
    assert root["children"][0]["process"] == "svc.exe"


def test_scenario_e_and_f_are_uncorrelated_but_keep_the_connection(store):
    for uid in ("C55555", "C88888"):
        r = build_process_tree(uid, store)
        assert r["status"] == "uncorrelated" and r["process_tree"] is None
        assert r["network_connection"]["uid"] == uid and r["correlation"]["reason"]


def test_scenario_g_unknown_uid(store):
    r = build_process_tree("C99999", store)
    assert r["status"] == "not_found" and r["process_tree"] is None and "C99999" in r["error"]


def test_pid_reuse_without_guids_falls_back_to_creation_time():
    s = make_store(
        [launch("10:00:00.000", 900, "cmd.exe", 1),
         launch("10:00:05.000", 1234, "ps.exe", 900),            # no ParentProcessGuid
         launch("10:30:00.000", 900, "notepad.exe", 1),
         launch("10:30:05.000", 3500, "upd.exe", 900),
         connect("10:00:09.000", 1234, "ps.exe", 5001), connect("10:30:09.000", 3500, "upd.exe", 5002)],
        [zeek("C1", "10:00:09.100", 5001), zeek("C2", "10:30:09.100", 5002)])
    assert lineage(build_process_tree("C1", s)["process_tree"])[-2:] == ["cmd.exe", "ps.exe"]
    assert lineage(build_process_tree("C2", s)["process_tree"])[-2:] == ["notepad.exe", "upd.exe"]


def test_guid_that_is_missing_does_not_fall_back_to_a_reused_pid():
    s = make_store(
        [launch("10:30:00.000", 900, "notepad.exe", 1),            # a *different* PID-900 process
         launch("10:30:05.000", 3500, "upd.exe", 900, pguid="{ghost}", g="{upd}"),
         connect("10:30:09.000", 3500, "upd.exe", 5002, g="{upd}")],
        [zeek("C2", "10:30:09.100", 5002)])
    root = build_process_tree("C2", s)["process_tree"]
    assert root["process"] is None and root["guid"] == "{ghost}"   # not notepad


def test_cycle_terminates():
    s = make_store(
        [launch("10:00:00.000", 1, "a.exe", 2, pguid="{b}", g="{a}"),
         launch("10:00:01.000", 2, "b.exe", 1, pguid="{a}", g="{b}"),
         connect("10:00:09.000", 1, "a.exe", 5000, g="{a}")],
        [zeek("C1", "10:00:09.100", 5000)])
    tree = build_process_tree("C1", s)["process_tree"]
    assert lineage(tree) == ["b.exe", "a.exe"]
    assert "cycle detected" in tree["note"]          # flagged on the oldest ancestor reached


def test_process_calling_itself_as_parent_terminates():
    s = make_store(
        [launch("10:00:00.000", 1, "a.exe", 1, pguid="{a}", g="{a}"),
         connect("10:00:09.000", 1, "a.exe", 5000, g="{a}")],
        [zeek("C1", "10:00:09.100", 5000)])
    tree = build_process_tree("C1", s)["process_tree"]
    assert tree["process"] == "a.exe" and "cycle detected" in tree["note"]


def test_connection_without_creation_event_still_returns_a_leaf():
    s = make_store([connect("10:00:09.000", 77, "late.exe", 5000, g="{late}")],
                   [zeek("C1", "10:00:09.100", 5000)])
    tree = build_process_tree("C1", s)["process_tree"]
    assert tree["process"] == "late.exe" and "not observed" in tree["note"]
    assert tree["network_connection"]["uid"] == "C1"


def test_ambiguous_match_is_reported_in_the_result():
    s = make_store(
        [launch("10:00:00.000", 11, "a.exe", 0, pguid=ZERO),
         launch("10:00:00.500", 22, "b.exe", 0, pguid=ZERO),
         connect("10:00:03.000", 11, "a.exe", 5000), connect("10:00:03.500", 22, "b.exe", 5000)],
        [zeek("C1", "10:00:03.400", 5000)])
    r = build_process_tree("C1", s)
    assert r["status"] == "ambiguous" and r["process_tree"]["process"] == "b.exe"
    assert r["correlation"]["alternatives"][0]["pid"] == 11


def test_max_depth_guard():
    rows = [launch("10:00:%02d.000" % (i % 60), i, "p%d.exe" % i, i - 1, pguid="{g%d}" % (i - 1), g="{g%d}" % i)
            for i in range(1, 80)]
    rows.append(connect("10:01:30.000", 79, "p79.exe", 5000, g="{g79}"))
    tree = build_process_tree("C1", make_store(rows, [zeek("C1", "10:01:30.100", 5000)]))["process_tree"]
    depth = len(lineage(tree))
    assert depth <= 65
