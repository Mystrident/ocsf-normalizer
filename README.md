# OCSF Normalizer & Process-Tree Reconstructor

Converts two different security log formats into one **OCSF 1.3.0** JSON representation,
links each network connection to the process that made it, and rebuilds that process's
ancestry as nested JSON.

| Input | Describes | Becomes (OCSF) |
|---|---|---|
| Sysmon-style JSON lines, EventID 1 | a process was created | Process Activity (1007) / Launch |
| Sysmon-style JSON lines, EventID 3 | a process opened a network connection | Network Activity (4001) / Open |
| Zeek `conn.log` (TSV) | a connection seen on the network | Network Activity (4001) / Traffic |

```
get_process_tree("C12345")
  explorer.exe (500) -> cmd.exe (900) -> powershell.exe (1234) -> 8.8.8.8:443 (Zeek UID C12345)
```

## The problem

Endpoint logs know *which process* did something; network logs know *which connection* happened.
Neither contains the other's identifier: a Zeek UID is not a PID, and Sysmon has no Zeek UID.
This tool normalizes both into one schema and **correlates** them on what they have in common.

## Quick start

Requires Python 3.10 (tested; 3.9+ is expected to work).

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pytest
```
```bash
# Linux / macOS / WSL
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
```

## Usage

```bash
python -m ocsf_tool normalize                 # writes output/events.ocsf.jsonl and validates every event
python -m ocsf_tool list                      # every Zeek UID and the process it correlates to
python -m ocsf_tool tree C12345               # ASCII tree + JSON
python -m ocsf_tool tree C12345 --format json # JSON only (also: --format tree)
```

Use your own logs with `--data-dir <folder containing sysmon.jsonl and conn.log>`
(or `normalize --sysmon <file> --zeek <file>`). `tree` exits 0 when a process was found,
1 when the UID is unknown or uncorrelated, 2 when input files are missing.

From Python:

```python
from ocsf_tool import get_process_tree
get_process_tree("C12345")            # uses the bundled dataset
```

Example result (trimmed):

```json
{
  "network_uid": "C12345",
  "status": "matched",
  "process_tree": {
    "process": "explorer.exe", "pid": 500,
    "children": [{
      "process": "cmd.exe", "pid": 900,
      "children": [{
        "process": "powershell.exe", "pid": 1234,
        "network_connection": {"destination": "8.8.8.8:443", "protocol": "tcp", "uid": "C12345",
                               "source": "192.168.1.10:51520", "time": "2026-11-26T10:00:09.200Z"}
      }]
    }]
  },
  "correlation": {"status": "matched", "method": "5-tuple + time window", "window_ms": 5000, "delta_ms": 200}
}
```

## How it works

```
sysmon.jsonl --> parsers/sysmon.py --\                                   /--> tree.py
                                      >-> normalize/* --> store.py --> correlate.py
conn.log     --> parsers/zeek.py   --/   (OCSF dicts)   (4 indexes)   (Zeek -> Sysmon)
```

1. **Parse** (`parsers/`): text lines become dicts. Malformed lines are *counted and reported*, never fatal.
   The Zeek parser reads the `#fields`/`#types` header and casts values (`-` becomes `None`); files without a
   header use the 7-column layout from the task sheet.
2. **Normalize** (`normalize/`): pure functions, source record in, OCSF event out. After this step nothing
   downstream knows which tool produced an event. The original record is kept in `raw_data`.
3. **Index** (`store.py`): one pass builds four in-memory dicts, so lookups are O(1) instead of rescanning every event:
   `proc_by_guid`, `proc_by_pid` (a *list* per PID, because Windows reuses PIDs), `sysnet_by_tuple`
   (a *list* per 5-tuple, because ephemeral ports get reused) and `zeek_by_uid`.
4. **Correlate** (`correlate.py`): a Zeek connection is matched to the Sysmon network event with the same
   **5-tuple** (src ip, src port, dst ip, dst port, protocol) whose time is within a window (default 5000 ms).
   The source port separates two processes talking to the same destination; the time window stops an old
   connection that reused a port from matching. Result: `matched`, `ambiguous` (several candidates; the closest
   is used and the others are listed) or `uncorrelated` (with a reason).
5. **Tree** (`tree.py`): from the matched event's process, walk `parent_process` upward until a process has no
   parent, then nest the chain with the connection at the leaf.

### Field mapping

**Sysmon EventID 1 -> Process Activity (class 1007, activity 1 Launch, type_uid 100701)**

| Sysmon | OCSF |
|---|---|
| UtcTime | `time`, `process.created_time` (epoch ms) |
| ProcessId / ProcessGuid | `process.pid` / `process.uid` |
| Image | `process.file.path`, `process.file.name`, `process.name` |
| CommandLine | `process.cmd_line` |
| ParentProcessId / ParentProcessGuid / ParentImage | `process.parent_process.pid / uid / file`; also `actor.process` (the launcher) |
| User | `actor.user.name`, `process.user.name` |
| Computer | `device.hostname` (`device.type_id` 0 = Unknown) |

**Sysmon EventID 3 -> Network Activity (class 4001, activity 1 Open, type_uid 400101)**

| Sysmon | OCSF |
|---|---|
| ProcessId / ProcessGuid / Image | `actor.process.pid / uid / file` |
| SourceIp, SourcePort | `src_endpoint.ip`, `src_endpoint.port` |
| DestinationIp, DestinationPort | `dst_endpoint.ip`, `dst_endpoint.port` |
| Protocol | `connection_info.protocol_name`, `protocol_num` |
| Initiated | `connection_info.direction_id` (2 Outbound / 1 Inbound) |

**Zeek conn.log -> Network Activity (class 4001, activity 6 Traffic, type_uid 400106)**

| Zeek | OCSF |
|---|---|
| ts | `time`, `start_time` (epoch ms) |
| uid | `connection_info.uid` |
| id.orig_h / id.orig_p | `src_endpoint.ip` / `.port` |
| id.resp_h / id.resp_p | `dst_endpoint.ip` / `.port` |
| proto | `connection_info.protocol_name`, `protocol_num` |
| duration | `duration`, `end_time` (ms) |
| orig_bytes / resp_bytes | `traffic.bytes_out` / `traffic.bytes_in` (+ `bytes`) |
| service, conn_state | `unmapped.service`, `unmapped.conn_state` |

`connection_info.direction_id` is 0 (Unknown) for Zeek: conn.log gives originator/responder, not which side is "ours".

### Edge cases handled

| Case | Behavior |
|---|---|
| Unknown UID | `status: not_found`, no crash |
| UID with no matching Sysmon event | `status: uncorrelated`, connection returned, reason explains why |
| Same 5-tuple, but far apart in time (port reuse) | `uncorrelated`: outside the time window |
| Same tuple, several candidates in window | `status: ambiguous`; closest chosen, alternatives listed |
| Two processes to the same destination | separated by source port |
| PID reuse | parent found by **GUID**; without GUIDs, by the latest process with that PID created before the child |
| Parent GUID not in logs | stub node `process: null` ("not observed"). It does *not* fall back to the PID, which might now belong to an unrelated process |
| Parent never logged / root (PID 0) | stub / tree stops |
| Cyclic or self-parenting ancestry | walk terminates, node flagged `cycle detected` |
| Connection seen but process creation never logged | leaf built from the network event, flagged |
| Malformed JSON / short TSV rows / unsupported EventIDs | skipped or ignored, counted in the summary |

## Testing and OCSF conformance

```bash
pytest          # 56 tests
```

Tests cover parsers, field mappings, the index, correlation, the tree (golden file in `tests/expected/`), the
CLI, and OCSF validation. `ocsf_tool/validate.py` checks every emitted event for the required attributes,
enum values and "at least one of" constraints OCSF 1.3.0 defines for the two classes used.

Those rules were read from the official schema, and the emitted events can be re-checked against it directly:

```bash
git clone --depth 1 --branch v1.3.0 https://github.com/ocsf/ocsf-schema.git
python tools/check_against_ocsf_schema.py ./ocsf-schema
```

## Dataset

`data/` holds a small hand-written mock dataset (one host, `WS01`, 192.168.1.10) where each record exists to
demonstrate one behavior. See [`data/DATASET.md`](data/DATASET.md).

## Project layout

```
ocsf_tool/
  parsers/        sysmon.py, zeek.py          raw text -> dicts (+ ParseStats)
  normalize/      sysmon.py, zeek.py, common.py   dicts -> OCSF events
  store.py        the four in-memory indexes
  correlate.py    Zeek connection -> Sysmon network event
  tree.py         get_process_tree()
  validate.py     OCSF 1.3.0 rule checks
  render.py       ASCII tree
  cli.py          python -m ocsf_tool ...
data/             mock dataset + DATASET.md
tests/            pytest suite, golden file
tools/            check_against_ocsf_schema.py
output/           sample normalized output
docs/DEMO.md      demo walkthrough
```

## Limitations

- Single host. Zeek records carry no hostname, so correlation assumes the sensor sees the endpoint's own IP.
- NAT between the endpoint and the sensor would change the source IP/port and break the 5-tuple join.
- In-memory only; a persistent store (e.g. SQLite) would be the next step for large logs.
- Sysmon EventIDs other than 1 and 3 are counted and ignored.
- Clock skew between hosts is absorbed only by the time window (`--window-ms`).
- Validation covers the classes and attributes this tool emits, not the whole OCSF schema.
