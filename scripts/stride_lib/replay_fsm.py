# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Canonical payload hashing, replay queue reconciliation, and still-owned P8 rollback checks."""

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from stride_lib.io_safe import _unwrap_blocks
from stride_lib.paths import _safe_session_dir


def _compute_canonical_payload_sha256(phase_data_obj: Any) -> str:
    """Compute a deterministic SHA-256 over normalized validated blocks (excluding timestamps/paths)."""
    blocks = _unwrap_blocks(phase_data_obj) if isinstance(phase_data_obj, dict) else phase_data_obj
    canonical_json = json.dumps(blocks, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _reopen_session_queue_if_managed(
    project_root: str,
    session_id: Optional[str],
    from_phase: int,
    *,
    include_p8r: bool = True,
    only_p8r: bool = False,
    command: str = "--reopen",
    strict: bool = False,
) -> None:
    """Safely reopen TESM queue tasks for a managed session; raise when strict=True."""
    if not session_id:
        return
    try:
        sdir = _safe_session_dir(project_root, session_id)
    except ValueError:
        if strict:
            raise
        return
    tq_path = sdir / "task_queue.yaml"
    if tq_path.is_symlink():
        if strict:
            raise ValueError(f"Symlink task_queue.yaml rejected: {tq_path}")
        return
    if not tq_path.exists():
        return
    scripts_dir = str(Path(__file__).resolve().parent.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import task_state

    try:
        with task_state._state_lock(tq_path):
            state = task_state.load_state(tq_path)
            if only_p8r:
                t09 = (state.get("tasks") or {}).get("T-09")
                changed = False
                if isinstance(t09, dict) and str(t09.get("status", "pending")) != "pending":
                    ts = task_state.now_iso()
                    entry = {"status": "pending", "command": command, "timestamp": ts}
                    if t09.get("status") == "active":
                        entry["phase"] = task_state._active_interval_phase(t09.get("history") or [])
                    t09["status"] = "pending"
                    t09["phase"] = None
                    t09["completed_at"] = None
                    t09.setdefault("history", []).append(entry)
                    changed = True
                if changed:
                    task_state._facade_save_state(tq_path, state)
            else:
                reopened = task_state.reopen_queue_tasks(
                    state, from_phase, include_p8r=include_p8r, command=command
                )
                if reopened:
                    task_state._facade_save_state(tq_path, state)
    except Exception as exc:
        if strict:
            raise
        print(f"Warning: unable to reconcile TESM queue during phase replay: {exc}", file=sys.stderr)


def _rollback_completed_session_if_owned(sess_data: Dict[str, Any]) -> bool:
    """Optimistic if-still-owned check for P8 completed-session rollback."""
    still_owned = (
        isinstance(sess_data, dict)
        and sess_data.get("status") == "completed"
        and set(range(1, 9)).issubset(set(sess_data.get("phases_completed") or []))
    )
    return still_owned
