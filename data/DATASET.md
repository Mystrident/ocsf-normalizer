# Mock dataset

Hand-written and synthetic. One Windows host (`WS01`, 192.168.1.10) on 2026-11-26 (UTC).
Every record exists to demonstrate one behavior, so the expected result of each is known in advance.

## Files

- `sysmon.jsonl` - Sysmon-style JSON lines. EventID 1 (process create), EventID 3 (network connect),
  plus one EventID 11 that is deliberately ignored and one truncated line that is deliberately malformed.
  Fields: `EventID, UtcTime, Computer, ProcessId, ProcessGuid, Image, CommandLine, User, ParentProcessId,
  ParentProcessGuid, ParentImage` (EID 1) and `..., Protocol, Initiated, SourceIp, SourcePort, DestinationIp,
  DestinationPort` (EID 3).
- `conn.log` - Zeek conn.log in real Zeek format: `#separator`, `#fields`, `#types` headers, tab-separated rows,
  `-` for unset values; one deliberately truncated row.

GUIDs are synthetic (`{4f1e0000-0000-0000-<generation>-<pid>}`); a second *generation* marks a reused PID.

## Scenarios and expected results

| | Scenario | Query | Expected |
|---|---|---|---|
| A | Happy path: explorer 500 -> cmd 900 -> powershell 1234 connects to 8.8.8.8:443 from port 51520 | `C12345` | explorer -> cmd -> powershell -> connection (matched, delta 200 ms) |
| B | chrome (2000) connects to the **same** destination in the same second, from port 51521 | `C67890` | explorer -> chrome (not powershell: source port differs) |
| C | PID reuse: cmd.exe had PID 900; later notepad.exe gets PID 900 and spawns updater.exe | `C22222` | explorer -> notepad -> updater; `C12345` still shows cmd, not notepad |
| D | Orphan: svc.exe's parent PID 2500 never appears in the logs | `C77777` | stub (`process: null`, PID 2500) -> svc.exe |
| E | Connection from 192.168.1.20, a host with no Sysmon data | `C55555` | uncorrelated |
| F | Same 5-tuple as A, 15 minutes later (source port reused) | `C88888` | uncorrelated: outside the time window |
| G | UID that does not exist | `C99999` | not_found |
| H | Malformed input: truncated JSON line, 3-column TSV row, EventID 11 | `normalize` | 1 + 1 skipped, 1 ignored; nothing crashes |

Cycles, ambiguous matches and PID reuse *without* GUIDs are built inline in `tests/test_tree.py` and
`tests/test_correlate.py` with the builders in `tests/helpers.py`.

## Timeline (UTC)

```
09:00:00  explorer 500 starts (root: parent PID 0)
10:00:00  cmd 900 starts
10:00:05  powershell 1234 starts
10:00:06  chrome 2000 starts
10:00:09  Sysmon: powershell -> 8.8.8.8:443 (src 51520)          Zeek C12345 at 10:00:09.200
10:00:09  Sysmon: chrome     -> 8.8.8.8:443 (src 51521)          Zeek C67890 at 10:00:09.300
10:05:00  svc 3000 starts (parent 2500 unobserved)
10:05:10  Sysmon: svc -> 198.51.100.7:22 (src 53000)             Zeek C77777 at 10:05:10.250
10:15:09                                                         Zeek C88888 (same tuple as C12345)
10:20:00                                                         Zeek C55555 (other host)
10:30:00  notepad starts, reusing PID 900
10:30:10  updater 3500 starts (parent: notepad)
10:30:20  Sysmon: updater -> 203.0.113.9:8080 (src 52000)        Zeek C22222 at 10:30:20.150
```
