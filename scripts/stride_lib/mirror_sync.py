# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Non-authoritative Host Task List projection helpers derived from durable TESM queue state."""

from stride_lib.task_queue_core import VALID_STATUSES


def reconcile_host_mirror_projection(state: dict, *, context_label: str = "sync") -> dict:
    """Compute host Task List mirror summary from durable queue state."""
    tasks = state.get("tasks") or {}
    counts = {s: 0 for s in VALID_STATUSES}
    active_ids = []
    for tid, task in tasks.items():
        if isinstance(task, dict):
            st = str(task.get("status", "pending"))
            counts[st] = counts.get(st, 0) + 1
            if st == "active":
                active_ids.append(tid)
    return {
        "session": state.get("session"),
        "context": context_label,
        "counts": counts,
        "active": active_ids,
    }
