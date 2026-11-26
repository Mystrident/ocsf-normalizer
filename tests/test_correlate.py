from ocsf_tool.correlate import AMBIGUOUS, MATCHED, UNCORRELATED, correlate
from ocsf_tool.store import EventStore

from helpers import connect, make_store, zeek


def test_dataset_a_matches_powershell(sysmon_path, zeek_path):
    store = EventStore.from_files(sysmon_path, zeek_path)
    c = correlate(store.zeek_by_uid["C12345"], store)
    assert c.status == MATCHED and c.delta_ms == 200
    assert c.sysmon_event["actor"]["process"]["pid"] == 1234


def test_source_port_separates_two_processes_to_same_destination(sysmon_path, zeek_path):
    store = EventStore.from_files(sysmon_path, zeek_path)
    ps = correlate(store.zeek_by_uid["C12345"], store).sysmon_event["actor"]["process"]["pid"]
    ch = correlate(store.zeek_by_uid["C67890"], store).sysmon_event["actor"]["process"]["pid"]
    assert (ps, ch) == (1234, 2000)


def test_same_tuple_far_in_time_is_not_matched(sysmon_path, zeek_path):
    store = EventStore.from_files(sysmon_path, zeek_path)
    c = correlate(store.zeek_by_uid["C88888"], store)    # scenario F
    assert c.status == UNCORRELATED and c.sysmon_event is None
    assert "nearest Sysmon event" in c.reason


def test_unknown_host_has_no_match(sysmon_path, zeek_path):
    store = EventStore.from_files(sysmon_path, zeek_path)
    c = correlate(store.zeek_by_uid["C55555"], store)    # scenario E
    assert c.status == UNCORRELATED and "no Sysmon network event" in c.reason


def test_window_is_configurable_and_inclusive():
    s = make_store([connect("10:00:00.000", 1, "a.exe", 5000)], [zeek("C1", "10:00:02.000", 5000)])
    z = s.zeek_by_uid["C1"]
    assert correlate(z, s, window_ms=2000).status == MATCHED       # exactly on the edge
    assert correlate(z, s, window_ms=1999).status == UNCORRELATED


def test_zeek_before_sysmon_still_matches():
    s = make_store([connect("10:00:01.000", 1, "a.exe", 5000)], [zeek("C1", "10:00:00.500", 5000)])
    c = correlate(s.zeek_by_uid["C1"], s)
    assert c.status == MATCHED and c.delta_ms == 500


def test_protocol_must_match():
    s = make_store([connect("10:00:00.000", 1, "a.exe", 5000, proto="udp")],
                   [zeek("C1", "10:00:00.100", 5000, proto="tcp")])
    assert correlate(s.zeek_by_uid["C1"], s).status == UNCORRELATED


def test_ambiguous_picks_closest_and_lists_alternatives():
    s = make_store([connect("10:00:00.000", 11, "a.exe", 5000),
                    connect("10:00:03.000", 22, "b.exe", 5000)],
                   [zeek("C1", "10:00:02.000", 5000)])
    c = correlate(s.zeek_by_uid["C1"], s)
    assert c.status == AMBIGUOUS
    assert c.sysmon_event["actor"]["process"]["pid"] == 22        # 1000 ms away vs 2000 ms
    assert [e["actor"]["process"]["pid"] for e, _ in c.alternatives] == [11]
    assert c.summary()["alternatives"][0]["pid"] == 11
