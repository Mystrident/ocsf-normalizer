"""Command line: python -m ocsf_tool {normalize,tree,list} ..."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import List, Optional

from .constants import DEFAULT_WINDOW_MS
from .correlate import correlate
from .pipeline import normalize_sysmon_file, normalize_zeek_file
from .render import render_tree
from .store import EventStore
from .tree import DEFAULT_DATA_DIR, build_process_tree
from .validate import validate_event


def _data_dir(arg: Optional[str]) -> Path:
    return Path(arg or os.environ.get("OCSF_DATA_DIR") or DEFAULT_DATA_DIR)


def _load_store(data_dir: Path) -> EventStore:
    return EventStore.from_files(data_dir / "sysmon.jsonl", data_dir / "conn.log")


def _cmd_normalize(args) -> int:
    data_dir = _data_dir(args.data_dir)
    sysmon_path = Path(args.sysmon) if args.sysmon else data_dir / "sysmon.jsonl"
    zeek_path = Path(args.zeek) if args.zeek else data_dir / "conn.log"
    sysmon_events, sysmon_stats = normalize_sysmon_file(sysmon_path)
    zeek_events, zeek_stats = normalize_zeek_file(zeek_path)
    events = sorted(sysmon_events + zeek_events, key=lambda e: e["time"])   # stable: keeps file order on ties

    bad = [(i, validate_event(e)) for i, e in enumerate(events, 1)]
    bad = [(i, p) for i, p in bad if p]
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=False) + "\n")

    kinds = Counter(f"{e['class_name']} / {e['activity_name']}" for e in events)
    print(f"Sysmon: {sysmon_stats.ok} parsed, {sysmon_stats.skipped} skipped, {sysmon_stats.ignored} ignored")
    print(f"Zeek:   {zeek_stats.ok} parsed, {zeek_stats.skipped} skipped")
    for err in sysmon_stats.errors + zeek_stats.errors:
        print(f"  skipped -> {err}")
    print(f"Wrote {len(events)} OCSF events to {out}")
    for kind, n in sorted(kinds.items()):
        print(f"  {n:>3}  {kind}")
    if bad:
        print(f"VALIDATION FAILED for {len(bad)} event(s):", file=sys.stderr)
        for i, problems in bad[:5]:
            print(f"  event #{i}: {'; '.join(problems)}", file=sys.stderr)
        return 1
    print(f"Validation: all {len(events)} events conform to the OCSF 1.3.0 rules we check")
    return 0


def _cmd_tree(args) -> int:
    try:
        store = _load_store(_data_dir(args.data_dir))
    except FileNotFoundError as exc:
        print(f"error: {exc.filename} not found (use --data-dir)", file=sys.stderr)
        return 2
    result = build_process_tree(args.network_uid, store, args.window_ms)
    if args.format in ("tree", "both"):
        print(render_tree(result))
    if args.format == "both":
        print()
    if args.format in ("json", "both"):
        print(json.dumps(result, indent=2))
    return 0 if result["status"] in ("matched", "ambiguous") else 1


def _cmd_list(args) -> int:
    try:
        store = _load_store(_data_dir(args.data_dir))
    except FileNotFoundError as exc:
        print(f"error: {exc.filename} not found (use --data-dir)", file=sys.stderr)
        return 2
    print(f"{'UID':<8} {'CONNECTION':<44} {'STATUS':<13} PROCESS")
    for uid, ev in store.zeek_by_uid.items():
        s, d, ci = ev["src_endpoint"], ev["dst_endpoint"], ev["connection_info"]
        conn = f"{s['ip']}:{s['port']} -> {d['ip']}:{d['port']} {ci['protocol_name']}"
        c = correlate(ev, store, args.window_ms)
        proc = ""
        if c.sysmon_event:
            p = c.sysmon_event["actor"]["process"]
            proc = f"{p.get('name', '?')} (PID {p['pid']})"
        print(f"{uid:<8} {conn:<44} {c.status:<13} {proc}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ocsf_tool", description="OCSF normalizer & process-tree reconstructor")
    sub = p.add_subparsers(dest="command", required=True)

    n = sub.add_parser("normalize", help="convert Sysmon + Zeek logs to OCSF JSON lines")
    n.add_argument("--data-dir", help="folder holding sysmon.jsonl and conn.log (default: bundled data/)")
    n.add_argument("--sysmon", help="Sysmon JSONL file (overrides --data-dir)")
    n.add_argument("--zeek", help="Zeek conn.log file (overrides --data-dir)")
    n.add_argument("-o", "--output", default="output/events.ocsf.jsonl")
    n.set_defaults(func=_cmd_normalize)

    t = sub.add_parser("tree", help="reconstruct the process tree behind a Zeek connection UID")
    t.add_argument("network_uid")
    t.add_argument("--data-dir")
    t.add_argument("--window-ms", type=int, default=DEFAULT_WINDOW_MS)
    t.add_argument("--format", choices=["tree", "json", "both"], default="both")
    t.set_defaults(func=_cmd_tree)

    l = sub.add_parser("list", help="list every Zeek UID and what it correlates to")
    l.add_argument("--data-dir")
    l.add_argument("--window-ms", type=int, default=DEFAULT_WINDOW_MS)
    l.set_defaults(func=_cmd_list)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
