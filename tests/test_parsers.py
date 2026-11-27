"""Tests for parsers/sysmon.py and parsers/zeek.py.

What these prove: good rows are parsed with the right types, and bad rows are
COUNTED and skipped instead of crashing or vanishing silently.
(`sysmon_path` / `zeek_path` are fixtures from conftest.py pointing at data/.)
"""
from ocsf_tool.parsers.sysmon import ParseStats, parse_sysmon_file, parse_sysmon_lines
from ocsf_tool.parsers.zeek import parse_zeek_file, parse_zeek_lines


def test_sysmon_dataset_counts(sysmon_path):
    # The bundled file has 11 good events, 1 truncated line, and 1 EventID 11.
    records, stats = parse_sysmon_file(sysmon_path)
    assert stats.ok == len(records) == 11
    assert stats.skipped == 1          # truncated JSON line
    assert stats.ignored == 1          # EventID 11 is not handled
    assert {r["EventID"] for r in records} == {1, 3}


def test_sysmon_malformed_lines_are_counted_not_fatal():
    stats = ParseStats()
    # 'not json'          -> invalid JSON                 (skipped)
    # '[]'                -> valid JSON but not an object (skipped)
    # {"EventID": 1}      -> EventID 1 but required fields missing (skipped)
    # {"EventID": "1"}    -> EventID is a string, not int (skipped)
    # ''                  -> blank line (ignored silently, not counted)
    lines = ['not json', '[]', '{"EventID": 1}', '{"EventID": "1"}', '']
    assert list(parse_sysmon_lines(lines, stats)) == []
    assert stats.skipped == 4 and stats.ok == 0     # blank line is not counted as skipped


def test_sysmon_missing_required_field_is_skipped():
    stats = ParseStats()
    # An EventID 3 line without SourceIp, SourcePort, etc.
    line = '{"EventID": 3, "UtcTime": "2026-11-26 10:00:00", "ProcessId": 1, "Image": "a.exe"}'
    assert list(parse_sysmon_lines([line], stats)) == []
    assert "SourceIp" in stats.errors[0]            # the error message names the missing field


def test_zeek_dataset_with_real_header(zeek_path):
    # 6 good rows + 1 truncated row (3 columns) in the real-format file.
    records, stats = parse_zeek_file(zeek_path)
    assert stats.ok == 6 and stats.skipped == 1
    first = records[0]
    assert first["uid"] == "C12345"
    # Type casting is driven by the #types header: time -> float, port -> int, etc.
    assert isinstance(first["ts"], float)
    assert first["id.orig_p"] == 51520 and isinstance(first["id.orig_p"], int)
    assert first["id.resp_h"] == "8.8.8.8" and first["proto"] == "tcp"
    assert first["duration"] == 1.52


def test_zeek_headerless_minimal_format_from_task_sheet():
    # No #fields line: the parser falls back to the 7 default columns.
    lines = ["1795687209.2\tC12345\t192.168.1.10\t51520\t8.8.8.8\t443\ttcp\n"]
    (rec,) = parse_zeek_lines(lines)
    assert rec["uid"] == "C12345" and rec["id.resp_p"] == 443


def test_zeek_unset_values_become_none():
    # A "-" cell (Zeek's "unset") must become None, not the string "-".
    lines = [
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\n",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\n",
        "1.0\tCx\t1.1.1.1\t1\t2.2.2.2\t2\tudp\t-\n",
    ]
    (rec,) = parse_zeek_lines(lines)
    assert rec["service"] is None


def test_zeek_bad_port_is_skipped():
    # Port "abc" cannot be cast to int: the row is skipped and counted.
    stats = ParseStats()
    line = "1.0\tCx\t1.1.1.1\tabc\t2.2.2.2\t2\ttcp\n"
    assert list(parse_zeek_lines([line], stats)) == []
    assert stats.skipped == 1
