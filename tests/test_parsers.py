from ocsf_tool.parsers.sysmon import ParseStats, parse_sysmon_file, parse_sysmon_lines
from ocsf_tool.parsers.zeek import parse_zeek_file, parse_zeek_lines


def test_sysmon_dataset_counts(sysmon_path):
    records, stats = parse_sysmon_file(sysmon_path)
    assert stats.ok == len(records) == 11
    assert stats.skipped == 1          # truncated JSON line
    assert stats.ignored == 1          # EventID 11 is not handled
    assert {r["EventID"] for r in records} == {1, 3}


def test_sysmon_malformed_lines_are_counted_not_fatal():
    stats = ParseStats()
    lines = ['not json', '[]', '{"EventID": 1}', '{"EventID": "1"}', '']
    assert list(parse_sysmon_lines(lines, stats)) == []
    assert stats.skipped == 4 and stats.ok == 0


def test_sysmon_missing_required_field_is_skipped():
    stats = ParseStats()
    line = '{"EventID": 3, "UtcTime": "2026-11-26 10:00:00", "ProcessId": 1, "Image": "a.exe"}'
    assert list(parse_sysmon_lines([line], stats)) == []
    assert "SourceIp" in stats.errors[0]


def test_zeek_dataset_with_real_header(zeek_path):
    records, stats = parse_zeek_file(zeek_path)
    assert stats.ok == 6 and stats.skipped == 1
    first = records[0]
    assert first["uid"] == "C12345"
    assert isinstance(first["ts"], float)
    assert first["id.orig_p"] == 51520 and isinstance(first["id.orig_p"], int)
    assert first["id.resp_h"] == "8.8.8.8" and first["proto"] == "tcp"
    assert first["duration"] == 1.52


def test_zeek_headerless_minimal_format_from_task_sheet():
    lines = ["1795687209.2\tC12345\t192.168.1.10\t51520\t8.8.8.8\t443\ttcp\n"]
    (rec,) = parse_zeek_lines(lines)
    assert rec["uid"] == "C12345" and rec["id.resp_p"] == 443


def test_zeek_unset_values_become_none():
    lines = [
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\n",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\n",
        "1.0\tCx\t1.1.1.1\t1\t2.2.2.2\t2\tudp\t-\n",
    ]
    (rec,) = parse_zeek_lines(lines)
    assert rec["service"] is None


def test_zeek_bad_port_is_skipped():
    stats = ParseStats()
    line = "1.0\tCx\t1.1.1.1\tabc\t2.2.2.2\t2\ttcp\n"
    assert list(parse_zeek_lines([line], stats)) == []
    assert stats.skipped == 1
