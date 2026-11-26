"""Tiny builders so edge-case tests can create their own Sysmon/Zeek records."""
from ocsf_tool.normalize.common import sysmon_time_to_ms
from ocsf_tool.normalize.sysmon import normalize_sysmon
from ocsf_tool.normalize.zeek import normalize_zeek_conn
from ocsf_tool.store import EventStore

ZERO = "{00000000-0000-0000-0000-000000000000}"


def guid(pid, gen=0):
    return "{t-%04d-%08d}" % (gen, pid)


def launch(t, pid, image, ppid, pguid=None, g=None, pimage="C:\\parent.exe"):
    rec = {"EventID": 1, "UtcTime": "2026-11-26 " + t, "Computer": "WS01", "ProcessId": pid,
           "Image": "C:\\bin\\" + image, "CommandLine": image, "User": "u",
           "ParentProcessId": ppid, "ParentImage": pimage}
    if g:
        rec["ProcessGuid"] = g
    if pguid:
        rec["ParentProcessGuid"] = pguid
    return rec


def connect(t, pid, image, sport, dip="8.8.8.8", dport=443, g=None, proto="tcp"):
    rec = {"EventID": 3, "UtcTime": "2026-11-26 " + t, "Computer": "WS01", "ProcessId": pid,
           "Image": "C:\\bin\\" + image, "User": "u", "Protocol": proto, "Initiated": True,
           "SourceIp": "10.0.0.5", "SourcePort": sport, "DestinationIp": dip,
           "DestinationPort": dport}
    if g:
        rec["ProcessGuid"] = g
    return rec


def zeek(uid, t, sport, dip="8.8.8.8", dport=443, proto="tcp"):
    return {"ts": sysmon_time_to_ms("2026-11-26 " + t) / 1000, "uid": uid,
            "id.orig_h": "10.0.0.5", "id.orig_p": sport, "id.resp_h": dip,
            "id.resp_p": dport, "proto": proto}


def make_store(sysmon=(), zeek_rows=()):
    store = EventStore()
    store.add_all(normalize_sysmon(r) for r in sysmon)
    store.add_all(normalize_zeek_conn(r) for r in zeek_rows)
    return store


def lineage(tree):
    """['explorer.exe', 'cmd.exe', ...] from the root down the single child chain."""
    out = []
    while tree:
        out.append(tree["process"])
        tree = (tree.get("children") or [None])[0]
    return out
