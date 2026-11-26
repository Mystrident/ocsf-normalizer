"""Link a Zeek connection to the Sysmon network event (and so the process) behind it.

A Zeek UID carries no PID, so we match on what both logs know: the 5-tuple
(src ip, src port, dst ip, dst port, protocol). The timestamp is a second check:
the Sysmon event must be within `window_ms` of the Zeek record, which stops an
old connection that reused the same source port from matching.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from .constants import DEFAULT_WINDOW_MS
from .store import EventStore, endpoint_key

MATCHED = "matched"
AMBIGUOUS = "ambiguous"        # >1 candidate inside the window; closest one was used
UNCORRELATED = "uncorrelated"  # no Sysmon event explains this connection


@dataclass(frozen=True)
class Correlation:
    status: str
    sysmon_event: Optional[dict] = None
    delta_ms: Optional[int] = None
    window_ms: int = DEFAULT_WINDOW_MS
    alternatives: Tuple[Tuple[dict, int], ...] = ()   # (event, delta_ms) not chosen
    reason: str = ""

    def summary(self) -> dict:
        out = {"status": self.status, "method": "5-tuple + time window",
               "window_ms": self.window_ms}
        if self.delta_ms is not None:
            out["delta_ms"] = self.delta_ms
        if self.reason:
            out["reason"] = self.reason
        if self.alternatives:
            out["alternatives"] = [
                {"pid": e["actor"]["process"]["pid"],
                 "guid": e["actor"]["process"].get("uid"), "delta_ms": d}
                for e, d in self.alternatives]
        return out


def correlate(zeek_event: dict, store: EventStore,
              window_ms: int = DEFAULT_WINDOW_MS) -> Correlation:
    same_tuple = store.sysnet_by_tuple.get(endpoint_key(zeek_event), [])
    scored = sorted(((abs(e["time"] - zeek_event["time"]), e) for e in same_tuple),
                    key=lambda pair: (pair[0], pair[1]["time"]))
    in_window = [(e, d) for d, e in scored if d <= window_ms]

    if not in_window:
        if scored:
            reason = (f"same 5-tuple seen, but nearest Sysmon event is {scored[0][0]} ms away "
                      f"(window is {window_ms} ms)")
        else:
            reason = "no Sysmon network event with this 5-tuple"
        return Correlation(UNCORRELATED, window_ms=window_ms, reason=reason)

    best, delta = in_window[0]
    if len(in_window) == 1:
        return Correlation(MATCHED, best, delta, window_ms)
    return Correlation(AMBIGUOUS, best, delta, window_ms, tuple(in_window[1:]),
                       reason=f"{len(in_window)} Sysmon events fit; chose the closest in time")
