"""Link a Zeek connection to the Sysmon network event (and so the process) behind it.

A Zeek UID carries no PID, so we match on what both logs know: the 5-tuple
(src ip, src port, dst ip, dst port, protocol). The timestamp is a second check:
the Sysmon event must be within `window_ms` of the Zeek record, which stops an
old connection that reused the same source port from matching.

THE IDEA IN ONE PICTURE
    Zeek   : 192.168.1.10:51520 -> 8.8.8.8:443 tcp   (knows the wire, not the process)
    Sysmon : 192.168.1.10:51520 -> 8.8.8.8:443 tcp   pid 1234 powershell.exe
    Same 5-tuple + close in time  =>  that connection belongs to powershell.exe

WHY THE SOURCE PORT MATTERS
    Two processes can hit the same destination at the same moment (powershell and
    chrome both -> 8.8.8.8:443). Each gets its own source port, so the 5-tuple
    tells them apart.

WHY THE TIME WINDOW MATTERS
    Source ports get reused. Without a time check, a connection 15 minutes later
    with the same 5-tuple would wrongly match an old Sysmon event.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from .constants import DEFAULT_WINDOW_MS
from .store import EventStore, endpoint_key

# The three possible outcomes (Correlation.status).
MATCHED = "matched"
AMBIGUOUS = "ambiguous"        # >1 candidate inside the window; closest one was used
UNCORRELATED = "uncorrelated"  # no Sysmon event explains this connection


@dataclass(frozen=True)        # frozen = immutable: a result object that can't be altered by accident
class Correlation:
    """The result of trying to match one Zeek connection."""
    status: str                                        # MATCHED / AMBIGUOUS / UNCORRELATED
    sysmon_event: Optional[dict] = None                # the chosen Sysmon network event (None if uncorrelated)
    delta_ms: Optional[int] = None                     # |Zeek time - Sysmon time| of the chosen event
    window_ms: int = DEFAULT_WINDOW_MS                 # the window that was used
    alternatives: Tuple[Tuple[dict, int], ...] = ()   # (event, delta_ms) not chosen
    reason: str = ""                                   # why it is ambiguous / uncorrelated

    def summary(self) -> dict:
        """A small JSON-friendly dict describing the match (embedded in the tree result)."""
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
    """Find the Sysmon network event that explains `zeek_event`."""
    # Step 1: candidates = every Sysmon network event with the identical 5-tuple (O(1) dict lookup).
    same_tuple = store.sysnet_by_tuple.get(endpoint_key(zeek_event), [])
    # Step 2: score each by time distance. Sort by distance, then by event time so ties are deterministic.
    scored = sorted(((abs(e["time"] - zeek_event["time"]), e) for e in same_tuple),
                    key=lambda pair: (pair[0], pair[1]["time"]))
    # Step 3: keep only those inside the window (inclusive: exactly window_ms still counts).
    in_window = [(e, d) for d, e in scored if d <= window_ms]

    # No candidate in the window -> uncorrelated, with a reason that says which of two cases it was.
    if not in_window:
        if scored:
            reason = (f"same 5-tuple seen, but nearest Sysmon event is {scored[0][0]} ms away "
                      f"(window is {window_ms} ms)")
        else:
            reason = "no Sysmon network event with this 5-tuple"
        return Correlation(UNCORRELATED, window_ms=window_ms, reason=reason)

    # in_window is sorted closest-first, so [0] is the best candidate.
    best, delta = in_window[0]
    if len(in_window) == 1:
        return Correlation(MATCHED, best, delta, window_ms)
    # More than one fits: still answer with the closest, but say so and list the rest
    # so the caller can see the answer is not certain.
    return Correlation(AMBIGUOUS, best, delta, window_ms, tuple(in_window[1:]),
                       reason=f"{len(in_window)} Sysmon events fit; chose the closest in time")
