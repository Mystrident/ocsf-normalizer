"""Tests for store.py: the four indexes and the PID-at-a-time lookup."""
from ocsf_tool.store import EventStore

from helpers import connect, launch, make_store, zeek


def test_indexes_built_from_dataset(sysmon_path, zeek_path):
    store = EventStore.from_files(sysmon_path, zeek_path)
    assert len(store.zeek_by_uid) == 6
    assert len(store.proc_by_guid) == 7                 # explorer, cmd, ps, chrome, svc, notepad, updater
    assert len(store.sysnet_by_tuple) == 4              # A, B, D, C connections
    # Parse stats are kept on the store so the CLI can report them.
    assert store.stats["sysmon"].skipped == 1 and store.stats["zeek"].skipped == 1


def test_proc_by_pid_is_a_list_to_survive_pid_reuse(sysmon_path, zeek_path):
    # PID 900 is cmd.exe at 10:00 and notepad.exe at 10:30: one key, two events, oldest first.
    store = EventStore.from_files(sysmon_path, zeek_path)
    names = [e["process"]["name"] for e in store.proc_by_pid[900]]
    assert names == ["cmd.exe", "notepad.exe"]          # oldest first


def test_process_at_picks_latest_created_before_time():
    s = make_store([launch("10:00:00.000", 900, "cmd.exe", 1),
                    launch("10:30:00.000", 900, "notepad.exe", 1)])
    # helper: "HH:MM:SS.mmm" -> epoch ms on the test date
    t = lambda hms: int(__import__("ocsf_tool.normalize.common", fromlist=["x"])
                        .sysmon_time_to_ms("2026-11-26 " + hms))
    assert s.process_at(900, t("10:00:05.000"))["process"]["name"] == "cmd.exe"      # between the two starts
    assert s.process_at(900, t("10:31:00.000"))["process"]["name"] == "notepad.exe"  # after the second
    assert s.process_at(900, t("09:00:00.000")) is None    # before anything had PID 900
    assert s.process_at(777, t("10:00:00.000")) is None    # PID never seen


def test_sysmon_and_zeek_network_events_are_kept_apart():
    # Same connection seen by both sources must land in DIFFERENT indexes.
    s = make_store([connect("10:00:00.000", 1, "a.exe", 5000)], [zeek("C1", "10:00:00.100", 5000)])
    assert list(s.zeek_by_uid) == ["C1"]
    assert len(s.sysnet_by_tuple) == 1
    (key,) = s.sysnet_by_tuple
    assert key == ("10.0.0.5", 5000, "8.8.8.8", 443, "tcp")     # the 5-tuple key
