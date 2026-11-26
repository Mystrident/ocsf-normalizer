import json

from ocsf_tool.cli import main
from ocsf_tool.render import render_tree
from ocsf_tool.tree import build_process_tree
from ocsf_tool.store import EventStore


def test_normalize_command_writes_valid_jsonl(tmp_path, capsys):
    out = tmp_path / "events.jsonl"
    assert main(["normalize", "-o", str(out)]) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in lines]
    assert len(events) == 17
    assert [e["time"] for e in events] == sorted(e["time"] for e in events)
    text = capsys.readouterr().out
    assert "11 parsed, 1 skipped, 1 ignored" in text and "Validation: all 17" in text


def test_tree_command_json_output_is_parseable(capsys):
    assert main(["tree", "C12345", "--format", "json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["network_uid"] == "C12345" and result["status"] == "matched"


def test_tree_command_ascii_output(capsys):
    assert main(["tree", "C12345", "--format", "tree"]) == 0
    out = capsys.readouterr().out
    for expected in ("explorer.exe (PID 500)", "+-- cmd.exe (PID 900)",
                     "+-- powershell.exe (PID 1234)", "Zeek UID: C12345"):
        assert expected in out
    out.encode("ascii")                                  # safe on any Windows console


def test_tree_command_exit_codes(capsys):
    assert main(["tree", "C99999", "--format", "tree"]) == 1      # not found
    assert main(["tree", "C88888", "--format", "tree"]) == 1      # uncorrelated
    assert main(["tree", "C12345", "--data-dir", "no/such/dir"]) == 2
    capsys.readouterr()


def test_list_command(capsys):
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "C12345" in out and "powershell.exe (PID 1234)" in out and "uncorrelated" in out


def test_render_orphan_and_uncorrelated(sysmon_path, zeek_path):
    store = EventStore.from_files(sysmon_path, zeek_path)
    orphan = render_tree(build_process_tree("C77777", store))
    assert "(unknown process) (PID 2500)" in orphan and "not observed" in orphan
    lost = render_tree(build_process_tree("C55555", store))
    assert "No process could be linked" in lost
    assert "no Zeek connection" in render_tree(build_process_tree("Cnope", store))
