"""Plain-ASCII rendering of a get_process_tree() result (safe on any Windows console)."""
from __future__ import annotations

from typing import List


def _label(node: dict) -> str:
    name = node.get("process") or "(unknown process)"
    text = f"{name} (PID {node['pid']})"
    if node.get("note"):
        text += f"   [{node['note']}]"
    return text


def render_tree(result: dict) -> str:
    uid = result["network_uid"]
    status = result["status"]
    if status == "not_found":
        return f"{uid}: {result['error']}"
    corr = result.get("correlation", {})
    detail = f", delta {corr['delta_ms']} ms" if "delta_ms" in corr else ""
    lines: List[str] = [f"Zeek UID {uid}  [{status}{detail}]"]
    if result["process_tree"] is None:
        conn = result["network_connection"]
        lines.append(f"No process could be linked: {corr.get('reason', '')}")
        lines.append(f"Connection: {conn['source']} -> {conn['destination']} {conn['protocol']}")
        return "\n".join(lines)

    node, indent = result["process_tree"], ""
    lines.append(_label(node))
    while True:
        if "network_connection" in node:
            c = node["network_connection"]
            lines += [f"{indent}|", f"{indent}+-- Network connection (Zeek UID: {c['uid']})",
                      f"{indent}      {c['source']} -> {c['destination']} {c['protocol']}"]
            break
        child = node["children"][0]
        lines += [f"{indent}|", f"{indent}+-- {_label(child)}"]
        indent += "    "
        node = child
    return "\n".join(lines)
