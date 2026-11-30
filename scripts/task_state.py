#!/usr/bin/env python3
# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""
task_state.py -- Task Execution State Machine (TESM) for STRIDE Threat Modeling

Manages task queue lifecycle for STRIDE sessions:
--register creates a PENDING task.
PENDING --start--> ACTIVE; PENDING --skip--> SKIPPED.
ACTIVE --complete--> DONE; ACTIVE --block--> BLOCKED.
ACTIVE --pause--> PENDING; ACTIVE --skip--> SKIPPED.
BLOCKED --unblock--> ACTIVE; BLOCKED --skip--> SKIPPED.

Sub-phases track the 4-Gate Sub-FSM within each active phase task:
S1-THINKING -> S2-PLANNING -> S3-EXECUTING -> S4-REFLECTING
(Also accepts legacy P1..P5 and G1..G4 prefixes for backward compatibility.)

Persistent atomic YAML storage with exclusive sibling locks prevents task loss
and lost updates across long sessions, compactions, and concurrent readers.
"""
import argparse
import contextlib
import copy
try:
    import fcntl
except ImportError:                                      # Windows
    fcntl = None
    import msvcrt
import io
import os
import re
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

import yaml

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
sys.modules.setdefault("task_state", sys.modules[__name__])

from stride_lib.io_safe import (
    MAX_YAML_ALIASES,
    MAX_YAML_BYTES,
    MAX_YAML_DEPTH,
    MAX_YAML_NODES,
    _StateDumper,
    _UniqueKeyLoader,
    _assert_safe_state_path,
    _copy_yaml_tree,
    _safe_read_yaml_text,
    safe_load_yaml_bounded as _io_safe_load_yaml_bounded,
)
from stride_lib.locks import LOCK_ORDER_HIERARCHY, _shared_lock_registry
from stride_lib.mirror_sync import reconcile_host_mirror_projection
from stride_lib.task_queue_core import (
    LEGACY_PHASES,
    PHASES,
    SATISFIES_DEPENDENCY,
    STRIDE_DETAILED_TASK,
    STRIDE_STANDARD_TASKS,
    TERMINAL_STATUSES,
    TRANSITIONS,
    Transition,
    VALID_STATUSES,
    Violation,
    _STRIDE_ALLOWED_STEP_TRANSITIONS,
    _active_interval_phase,
    _canonical_phase,
    _dependency_reaches,
    _facade_save_state,
    _history_transition_is_allowed,
    _is_stride_workflow,
    now_iso,
    p8r_open_queue_task,
    reopen_queue_tasks,
    state_violations,
    verify_state,
)


def safe_load_yaml_bounded(raw_text: str):
    return _io_safe_load_yaml_bounded(raw_text, unique_tree=True)


def _die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def _unmeasured(reason: str) -> None:
    print("UNMEASURED: " + " ".join(reason.splitlines()), file=sys.stderr)
    sys.exit(3)


def load_raw_state(path: Path) -> dict:
    """Read verification input and reject symlink/oversized/malformed containers."""
    try:
        raw = _safe_read_yaml_text(path)
    except FileNotFoundError as exc:
        _unmeasured(f"cannot read YAML state {path}: {exc}. Use --init to create one.")
    except (OSError, UnicodeError, ValueError) as exc:
        _unmeasured(f"cannot read YAML state {path}: {exc}")
    try:
        state = safe_load_yaml_bounded(raw)
    except Exception as exc:
        _unmeasured(f"cannot load YAML state {path}: {type(exc).__name__}: {exc}")
    if not isinstance(state, dict):
        _unmeasured(f"Invalid state file: {path} (expected YAML mapping)")
    if "tasks" not in state:
        _unmeasured(f"Invalid state file: {path} (missing 'tasks' key)")
    if not isinstance(state["tasks"], dict):
        _unmeasured("tasks must be a mapping")
    for tid, task in state["tasks"].items():
        if not isinstance(task, dict):
            _unmeasured(f"task {tid}: expected a mapping")
        if not isinstance(task.get("depends_on", []), list):
            _unmeasured(f"task {tid}: depends_on must be a list")
    return state


def load_state(path: Path) -> dict:
    state = load_raw_state(path)
    for tid, task in state["tasks"].items():
        if not isinstance(task.get("status"), str):
            _unmeasured(f"task {tid}: status must be a string")
        for key, element_type in (("history", dict), ("depends_on", str), ("artifacts", str)):
            items = task.get(key, [] if key != "history" else None)
            if not isinstance(items, list) or any(not isinstance(item, element_type) for item in items):
                element = "mappings" if element_type is dict else "strings"
                _unmeasured(f"task {tid}: {key} must be a list of {element}")
    return state


def _print_violations(messages: list[str]) -> None:
    for message in messages:
        print(message)
    print(f"VIOLATIONS: {len(messages)}")


def report_verification(state: dict, *, announce: bool = False) -> bool:
    violations = verify_state(state)
    if violations:
        _print_violations(violations)
        return False
    if announce:
        print(f"VERIFIED: {len(state['tasks'])} tasks consistent")
    return True


def _atomic_write_yaml(path: Path, data: dict) -> None:
    """Atomically write YAML to `path` via same-dir temp file + os.replace."""
    tmp = None
    mode = path.stat().st_mode & 0o7777 if path.exists() else None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
            encoding="utf-8",
        ) as f:
            tmp = Path(f.name)
            yaml.dump(
                data,
                f,
                Dumper=_StateDumper,
                default_flow_style=False,
                sort_keys=False,
                allow_unicode=True,
            )
            if mode is not None:
                os.fchmod(f.fileno(), mode)
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass


def save_state(path: Path, state: dict) -> None:
    _assert_safe_state_path(path)
    for task in state.get("tasks", {}).values():
        if task["status"] != "active" and task.get("phase") is not None:
            task["phase"] = None
    if violations := state_violations(state):
        old_keys = {v.key for v in state_violations(load_raw_state(path))} if path.exists() else set()
        added = [v.message for v in violations if v.key not in old_keys]
        if added:
            _print_violations(added)
            _die("refusing to save inconsistent task queue")
    try:
        _atomic_write_yaml(path, state)
    except OSError as exc:
        _die(f"cannot write {path}: {exc.strerror}")


def _history_entry(status: str, command: str) -> dict:
    return {"status": status, "command": command, "timestamp": now_iso()}


def _parse_deps(raw) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    out: list[str] = []
    for item in raw:
        for piece in str(item).split(","):
            piece = piece.strip()
            if piece:
                out.append(piece)
    return out


# ── Commands ──────────────────────────────────────────────────────────


def do_init(args: argparse.Namespace) -> None:
    path = Path(args.state)
    _assert_safe_state_path(path)
    if path.exists() and not getattr(args, "force", False):
        try:
            data = safe_load_yaml_bounded(_safe_read_yaml_text(path))
            empty = (
                data is None
                or data == {}
                or (
                    isinstance(data, dict)
                    and set(data) <= {"session", "created", "goal", "tasks"}
                    and data.get("tasks") == {}
                    and data.get("goal", "") in (None, "")
                    and all(isinstance(data[key], str) for key in ("session", "created") if key in data)
                )
            )
        except Exception:
            empty = False
        if not empty:
            _die(
                f"Refusing to overwrite existing task queue {path} "
                "(unreadable or contains existing payload); pass --force to re-initialize."
            )
        print(f"NOTE: re-initializing empty task queue file {path}")
    elif path.exists():
        print(f"WARNING: overwriting existing task queue file {path} (--force)")
    session = args.session or f"session-{datetime.now().strftime('%Y-%m-%d')}"
    goal = args.goal or ""
    state = {"session": session, "goal": goal, "created": now_iso(), "tasks": {}}
    save_state(path, state)
    print(f"Initialized task queue: {path} (session={session})")


def seed_stride_session_tasks(
    state_path: Path,
    session_id: str,
    project_name: str,
    detailed: bool = False,
    force: bool = False,
) -> dict:
    """Initialize `task_queue.yaml` with STRIDE's standard 8 (or 9 with P8R) phase tasks under lock."""
    state_path = Path(state_path)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    with _state_lock(state_path):
        if state_path.exists() and not force:
            existing = load_state(state_path)
            if _is_stride_workflow(existing) and existing.get("workflow") != "stride":
                existing["workflow"] = "stride"
                save_state(state_path, existing)
            return existing
        tasks_spec = list(STRIDE_STANDARD_TASKS)
        if detailed:
            tasks_spec.append(STRIDE_DETAILED_TASK)
        tasks = {}
        ts = now_iso()
        for tid, priority, deps, desc, acceptance in tasks_spec:
            tasks[tid] = {
                "description": desc,
                "status": "pending",
                "phase": None,
                "depends_on": list(deps),
                "acceptance": acceptance,
                "priority": priority,
                "retries": 0,
                "max_retries": 3,
                "started_at": None,
                "completed_at": None,
                "artifacts": [],
                "reason": None,
                "history": [{"status": "pending", "command": "--register", "timestamp": ts}],
            }
        state = {
            "session": session_id,
            "goal": f"Complete 8-phase STRIDE threat modeling assessment for {project_name}",
            "workflow": "stride",
            "created": ts,
            "tasks": tasks,
        }
        save_state(state_path, state)
        return state


def do_set_goal(args: argparse.Namespace, state: dict) -> None:
    text = (args.goal or "").strip()
    if not text:
        _die("--goal requires non-empty objective text")
    old = state.get("goal", "")
    state["goal"] = text
    disp = text if len(text) <= 56 else text[:53] + "..."
    print(f"Session goal updated → {disp}" + ("  (was set)" if old else "  (was empty)"))


def do_register(args: argparse.Namespace, state: dict) -> None:
    tid = args.id
    if not tid:
        _die("--register requires --id")
    if tid in state["tasks"]:
        _die(f"Task {tid} already exists")
    depends = _parse_deps(args.depends_on)
    if tid in depends:
        _die(f"Task {tid} cannot depend on itself (self-cycle rejected)")
    for dep in depends:
        if dep not in state["tasks"]:
            _die(
                f"Dependency {dep} not found (register dependencies first). "
                "Accepted syntax: --depends-on T-01 T-02  or  --depends-on T-01,T-02"
            )
    state["tasks"][tid] = {
        "description": args.description or "",
        "status": "pending",
        "phase": None,
        "depends_on": depends,
        "acceptance": args.acceptance or "",
        "priority": args.priority,
        "retries": 0,
        "max_retries": args.max_retries,
        "started_at": None,
        "completed_at": None,
        "artifacts": [],
        "reason": None,
        "history": [_history_entry("pending", "--register")],
    }
    dep_str = f" (depends on: {', '.join(depends)})" if depends else ""
    print(f"Registered {tid}: {args.description or '(no description)'}{dep_str}")


def _transition(
    state: dict,
    args: argparse.Namespace,
    command: str,
    reason: str | None = None,
    artifact: str | None = None,
) -> None:
    tid = args.id
    if not tid:
        _die(f"{command} requires --id")
    tasks = state["tasks"]
    if tid not in tasks:
        _die(f"Task {tid} not found")
    task = tasks[tid]
    current = task["status"]
    transition = TRANSITIONS.get((current, command))
    if transition is None:
        if current in TERMINAL_STATUSES:
            _die(f"Cannot transition from terminal state {current.upper()}")
        sources = "/".join(source.upper() for source, name in TRANSITIONS if name == command)
        _die(f"Invalid transition: {current.upper()} -> {command} (requires {sources})")
    if transition.require_reason and not reason:
        _die(
            f"{command} requires --reason (why this task is not needed); "
            "its dependents will then need --start --force"
        )
    if transition.check_dependencies and not getattr(args, "force", False) and not _deps_met(task, tasks):
        unmet = [
            d for d in task.get("depends_on", [])
            if d not in tasks or tasks[d]["status"] not in SATISFIES_DEPENDENCY
        ]
        _die(f"Task {tid} has unmet dependencies: {unmet}. Resolve them first, or pass --force to start anyway.")

    if command == "--complete" and current == "active" and _is_stride_workflow(state) and not getattr(args, "force", False):
        cur_phase = _canonical_phase(_active_interval_phase(task["history"]))
        if cur_phase != "S4-REFLECTING":
            _die(
                f"Task {tid} is at step phase {cur_phase!r}; STRIDE workflow requires "
                "S1-THINKING -> S2-PLANNING -> S3-EXECUTING -> S4-REFLECTING before --complete (or pass --force)"
            )

    target = transition.target
    if target == "blocked":
        task["retries"] = task.get("retries", 0) + 1
    task["status"] = target
    entry = _history_entry(target, command)
    if current == "active":
        entry["phase"] = _active_interval_phase(task["history"])
    task["phase"] = None
    task["history"].append(entry)
    if reason:
        task["reason"] = reason
    if artifact:
        task.setdefault("artifacts", []).append(artifact)
    if target == "active" and task.get("started_at") is None:
        task["started_at"] = now_iso()
    if target == "done":
        task["completed_at"] = now_iso()
        if current == "active" and _is_stride_workflow(state) and getattr(args, "force", False):
            if _canonical_phase(_active_interval_phase(task["history"])) != "S4-REFLECTING":
                entry["forced"] = True
    print(f"{tid}: {current.upper()} -> {target.upper()}")
    if target == "blocked":
        mr = task.get("max_retries")
        if isinstance(mr, int) and mr > 0 and task["retries"] > mr:
            print(
                f"  WARN: {tid} has retries={task['retries']} > max_retries={mr}. "
                f"Consider `--skip --id {tid}` or re-plan.",
                file=sys.stderr,
            )


def do_start(args: argparse.Namespace, state: dict) -> None:
    _transition(state, args, "--start")


def do_complete(args: argparse.Namespace, state: dict) -> None:
    _transition(state, args, "--complete", artifact=getattr(args, "artifact", None))


def do_block(args: argparse.Namespace, state: dict) -> None:
    _transition(state, args, "--block", reason=args.reason or "blocked")


def do_skip(args: argparse.Namespace, state: dict) -> None:
    _transition(state, args, "--skip", reason=(args.reason or "").strip())


def do_unblock(args: argparse.Namespace, state: dict) -> None:
    _transition(state, args, "--unblock")


def do_pause(args: argparse.Namespace, state: dict) -> None:
    _transition(state, args, "--pause")


def _deps_met(task: dict, tasks: dict) -> bool:
    for dep_id in task.get("depends_on", []):
        dep = tasks.get(dep_id)
        if not dep or dep["status"] not in SATISFIES_DEPENDENCY:
            return False
    return True


def do_next(state: dict) -> None:
    if not report_verification(state):
        sys.exit(1)
    tasks = state.get("tasks", {})
    if not tasks:
        print("No tasks registered.")
        return

    active = [tid for tid, t in tasks.items() if t["status"] == "active"]
    if active:
        for tid in active:
            print(f"ACTIVE: {tid} — {tasks[tid].get('description') or '(no description)'}")
        return

    candidates = []
    for tid, task in tasks.items():
        if task["status"] != "pending":
            continue
        if not _deps_met(task, tasks):
            continue
        candidates.append((task.get("priority", 5), tid, task))
    candidates.sort()

    if not candidates:
        blocked = [tid for tid, t in tasks.items() if t["status"] == "blocked"]
        waiting = [tid for tid, t in tasks.items() if t["status"] == "pending"]
        parts = []
        if blocked:
            parts.append(f"{len(blocked)} blocked — {', '.join(blocked)}")
        if waiting:
            parts.append(
                f"{len(waiting)} pending with unsatisfied dependencies — {', '.join(waiting)} "
                "(a SKIPPED prerequisite does not satisfy; use --start --force or re-plan)"
            )
        print("NO READY TASKS: " + "; ".join(parts) if parts else "CONVERGED: All tasks completed.")
        return

    _, tid, task = candidates[0]
    print(f"NEXT: {tid} (priority {task.get('priority', 5)}) — {task.get('description') or '(no description)'}")
    if task.get("acceptance"):
        print(f"  Acceptance: {task['acceptance']}")
    if task.get("depends_on"):
        print(f"  Dependencies: {', '.join(task['depends_on'])} (all met)")


def do_summary(state: dict) -> None:
    if not report_verification(state):
        print("Convergence: NOT CONVERGED (state verification failed)")
        sys.exit(1)
    tasks = state.get("tasks", {})
    print("=== Task Queue Summary ===")
    print(f"Session: {state.get('session', 'unknown')}")
    print()

    if not tasks:
        print("  (no tasks registered)")
        print("\nConvergence: no tasks")
        return

    counts = {s: 0 for s in VALID_STATUSES}
    for t in tasks.values():
        counts[t["status"]] += 1
    total = len(tasks)

    icons = {"done": "[done]", "active": "[>>>>]", "pending": "[    ]", "blocked": "[BLKD]", "skipped": "[SKIP]"}

    for tid in tasks:
        t = tasks[tid]
        icon = icons.get(t["status"], "[????]")
        desc = str(t.get("description") or "(no description)")[:55]
        dep_str = f"  (deps: {','.join(t['depends_on'])})" if t.get("depends_on") else ""
        print(f"  {icon} {tid}: {desc}{dep_str}")

    done_count = counts["done"] + counts["skipped"]
    print(
        f"\nProgress: {done_count}/{total} complete "
        f"({counts['done']} done, {counts['skipped']} skipped, "
        f"{counts['active']} active, {counts['pending']} pending, "
        f"{counts['blocked']} blocked)"
    )

    if done_count == total:
        print("Convergence: CONVERGED (all tasks terminal)")
    else:
        remaining = [tid for tid, t in tasks.items() if t["status"] not in TERMINAL_STATUSES]
        print(f"Convergence: NOT CONVERGED (remaining: {', '.join(remaining)})")


def _resolve_phase_arg(phase: str) -> str | None:
    if not phase:
        return None
    if phase in PHASES:
        return phase
    if phase in LEGACY_PHASES:
        return LEGACY_PHASES[phase]
    for p in PHASES:
        if phase == p[:2]:
            return p
    return None


def do_set_phase(args: argparse.Namespace, state: dict) -> None:
    if not args.id:
        _die("--set-phase requires --id")
    tid = args.id
    if tid not in state["tasks"]:
        _die(f"Task {tid} not found")
    task = state["tasks"][tid]
    if task["status"] != "active":
        _die(f"Task {tid} is {task['status'].upper()}, not ACTIVE (only active tasks have phases)")
    phase = args.phase
    if not phase:
        _die("--set-phase requires --phase (e.g., S1-THINKING or S1)")
    matched = _resolve_phase_arg(phase)
    if not matched:
        _die(f"Unknown phase '{phase}'. Valid: {', '.join(p[:2] for p in PHASES)} (or S1-THINKING..S4-REFLECTING)")
    current = _active_interval_phase(task["history"])
    canon_current = _canonical_phase(current)
    if _is_stride_workflow(state) and not getattr(args, "force", False):
        allowed = _STRIDE_ALLOWED_STEP_TRANSITIONS.get(canon_current, set())
        if matched not in allowed:
            _die(
                f"Invalid STRIDE step transition for {tid}: {canon_current!r} -> {matched!r} "
                f"(allowed: {sorted(allowed)})"
            )
    if canon_current != matched:
        task["history"].append({**_history_entry("phase", "--set-phase"), "phase": matched})
    if _canonical_phase(task.get("phase")) != matched:
        task["phase"] = matched
    print(f"{tid}: phase set to {matched}")


def _print_phase_entry(phase: str) -> int:
    """Print compaction gate reminder after phase transition is saved and unlocked."""
    dsx_path = Path(__file__).resolve().with_name("dsx.py")
    if not dsx_path.exists():
        print(
            '  gate entry: if this context was compacted since you last read SKILL.md in full, '
            'Read it now (SKILL.md "After a compaction")'
        )
        return 0

    child_env = os.environ.copy()
    child_env["PYTHONIOENCODING"] = "utf-8"
    try:
        result = subprocess.run(
            [sys.executable, str(dsx_path), "audit", "inject", "--phase", phase],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=child_env,
            timeout=60,
        )
        code, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        code, stdout, stderr = "timeout", "", "dsx audit inject: timed out after 60 s"
    except OSError as exc:
        code, stdout, stderr = "unavailable", "", str(exc)
    except UnicodeError as exc:
        code, stdout, stderr = "decode", "", f"dsx audit inject: could not decode output: {exc}"

    if code != 0:
        print(
            f"phase rules: UNMEASURED — phase saved, but the rule checklist could not be read (dsx exit {code}); "
            f"retry dsx audit inject --phase {phase}, not --set-phase"
        )
        if stderr.splitlines():
            print(stderr.splitlines()[-1], file=sys.stderr)
        return 3
    has_rules = any(line.startswith("- AR-") for line in stdout.splitlines())
    if has_rules:
        print(stdout, end="")
    elif "no audit-rules dir found" in stderr:
        print("phase rules: no experience store (dsx: no audit-rules dir found)")
    else:
        print(f"phase rules: no rule targets {phase} in this project's store")
    return 0


# ── Graph Rendering ───────────────────────────────────────────────────


def _topo_sort(tasks: dict) -> list[str]:
    in_degree = {tid: 0 for tid in tasks}
    for tid, t in tasks.items():
        for dep in t.get("depends_on", []):
            if dep in tasks:
                in_degree[tid] += 1
    queue = sorted(
        [tid for tid, deg in in_degree.items() if deg == 0],
        key=lambda t: tasks[t].get("priority", 5),
    )
    result = []
    while queue:
        tid = queue.pop(0)
        result.append(tid)
        for other_tid, other_t in tasks.items():
            if tid in other_t.get("depends_on", []):
                in_degree[other_tid] -= 1
                if in_degree[other_tid] == 0:
                    queue.append(other_tid)
                    queue.sort(key=lambda t: tasks[t].get("priority", 5))
    cyclic = [tid for tid in tasks if tid not in result]
    if cyclic:
        print(
            f"  WARN: dependency cycle detected among: {', '.join(cyclic)}. "
            "Order below may violate declared deps. Review --depends-on for these tasks.",
            file=sys.stderr,
        )
        for tid in cyclic:
            result.append(tid)
    return result


def _render_phase_bar(current_phase: str | None) -> str:
    canonical = _canonical_phase(current_phase)
    phase_idx = -1
    if canonical:
        for i, p in enumerate(PHASES):
            if canonical == p or canonical.startswith(p[:2]):
                phase_idx = i
                break
    parts = []
    for i, p in enumerate(PHASES):
        short = p[:2]
        if i < phase_idx:
            parts.append(f"{short}x")
        elif i == phase_idx:
            parts.append(f"{short}>")
        else:
            parts.append(f"{short} ")
    return " ".join(parts)


def _elapsed(started_at: str | None) -> str:
    if not started_at:
        return ""
    try:
        start = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        mins = int((now - start).total_seconds() / 60)
        if mins < 1:
            return "<1m"
        elif mins < 60:
            return f"{mins}m"
        else:
            return f"{mins // 60}h{mins % 60}m"
    except (ValueError, TypeError):
        return ""


def do_graph(state: dict) -> None:
    if not report_verification(state):
        sys.exit(1)
    tasks = state.get("tasks", {})
    if not tasks:
        print("No tasks registered.")
        return

    session = state.get("session", "unknown")
    total = len(tasks)
    done_count = sum(1 for t in tasks.values() if t["status"] in TERMINAL_STATUSES)
    active_phase = next((t.get("phase") for t in tasks.values() if t["status"] == "active"), None)
    order = _topo_sort(tasks)

    children: dict[str, list[str]] = {tid: [] for tid in tasks}
    for tid, t in tasks.items():
        for dep in t.get("depends_on", []):
            if dep in children:
                children[dep].append(tid)

    markers = {"done": "####", "active": ">>>>", "pending": "    ", "blocked": "BLKD", "skipped": "SKIP"}
    goal = state.get("goal", "")

    width = 64
    lines = ["=" * width]
    phase_str = f" | {active_phase}" if active_phase else ""
    lines.append(f"  TASK MAP | {session} | {done_count}/{total} done{phase_str}")
    if goal:
        goal_display = goal if len(goal) <= 56 else goal[:53] + "..."
        lines.append(f"  GOAL: {goal_display}")
    lines.append("=" * width)

    for i, tid in enumerate(order):
        t = tasks[tid]
        marker = markers.get(t["status"], "????")
        desc = str(t.get("description") or "(no description)")
        if len(desc) > 40:
            desc = desc[:37] + "..."

        if t["status"] == "active":
            elapsed = _elapsed(t.get("started_at"))
            elapsed_str = f" ({elapsed})" if elapsed else ""
            lines.append(f"  [{marker}] {tid}: {desc}")
            lines.append(f"       >>> HERE{elapsed_str}  {_render_phase_bar(t.get('phase'))}")
        else:
            lines.append(f"  [{marker}] {tid}: {desc}")

        kids = children.get(tid, [])
        if len(kids) == 1:
            lines.append("    |")
        elif len(kids) > 1:
            lines.append(f"    +---> {', '.join(kids)}")
        elif i < len(order) - 1:
            next_tid = order[i + 1]
            if tid in tasks[next_tid].get("depends_on", []):
                lines.append("    |")
            elif tasks[next_tid].get("depends_on"):
                dep_str = ",".join(tasks[next_tid]["depends_on"])
                lines.append(f"    :     (next needs: {dep_str})")
            else:
                lines.append("    |")

    lines.append("-" * width)
    lines.append("  [####]=done [>>>>]=active [    ]=pending [BLKD]=blocked")
    if any(t["status"] == "active" and str(_canonical_phase(t.get("phase")) or "").startswith("S4") for t in tasks.values()):
        lines.append("  Gate loop: S4-REFLECTING -> S3-EXECUTING if checks fail (see WORKFLOW.md)")
    lines.append("=" * width)
    print("\n".join(lines))


def do_check_convergence(state: dict) -> None:
    if not report_verification(state):
        sys.exit(1)
    tasks = state.get("tasks", {})
    if not tasks:
        print("No tasks registered.")
        sys.exit(1)
    for tid, task in tasks.items():
        if task["status"] not in TERMINAL_STATUSES:
            non_terminal = [(tid2, t["status"]) for tid2, t in tasks.items() if t["status"] not in TERMINAL_STATUSES]
            summary = ", ".join(f"{t}={s}" for t, s in non_terminal)
            print(f"NOT CONVERGED: {summary}")
            sys.exit(1)
    total = len(tasks)
    done = sum(1 for t in tasks.values() if t["status"] == "done")
    skipped = sum(1 for t in tasks.values() if t["status"] == "skipped")
    print(f"CONVERGED: {total} tasks ({done} done, {skipped} skipped)")
    sys.exit(0)


# ── CLI ───────────────────────────────────────────────────────────────


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Task Execution State Machine (TESM) for STRIDE sessions.")
    p.add_argument("--state", required=True, help="Path to task_queue.yaml")
    p.add_argument("--init", action="store_true", help="Initialize task queue")
    p.add_argument("--seed-stride", action="store_true", help="Seed standard STRIDE P1-P8 (or P8R) tasks")
    p.add_argument("--register", action="store_true", help="Register new task")
    p.add_argument("--start", action="store_true", help="Start task (PENDING -> ACTIVE)")
    p.add_argument("--complete", action="store_true", help="Complete task (ACTIVE -> DONE)")
    p.add_argument("--block", action="store_true", help="Block task (ACTIVE -> BLOCKED)")
    p.add_argument("--skip", action="store_true", help="Skip task (PENDING/ACTIVE/BLOCKED -> SKIPPED)")
    p.add_argument("--unblock", action="store_true", help="Unblock task (BLOCKED -> ACTIVE)")
    p.add_argument("--pause", action="store_true", help="Pause task (ACTIVE -> PENDING)")
    p.add_argument("--next", action="store_true", help="Find next ready task")
    p.add_argument("--summary", action="store_true", help="Print task progress")
    p.add_argument("-g", "--graph", action="store_true", help="Display task execution map (DAG)")
    p.add_argument("--set-phase", action="store_true", help="Set 4-Gate sub-phase of active task")
    p.add_argument("--check-convergence", action="store_true", help="Check if all tasks are terminal")
    p.add_argument("--verify", action="store_true", help="Check raw state consistency (exit 0/1/3)")
    p.add_argument("--session", help="Session ID/name (for --init / --seed-stride)")
    p.add_argument("--project", default="PROJECT", help="Project name (for --seed-stride)")
    p.add_argument("--detailed", action="store_true", help="Include T-09 P8R task in --seed-stride")
    p.add_argument("--goal", help="Session goal / core kernel")
    p.add_argument("--id", help="Task ID (e.g., T-01)")
    p.add_argument("--description", help="Task description")
    p.add_argument("--acceptance", help="Acceptance criteria")
    p.add_argument("--depends-on", nargs="+", default=None, help="Dependency task IDs")
    p.add_argument("--priority", type=int, default=5, help="Priority 1-10 (1=highest)")
    p.add_argument("--max-retries", type=int, default=3, help="Retry warning threshold on block")
    p.add_argument("--phase", help="Gate sub-phase (S1..S4) for --set-phase OR integer phase 1..8 for --reopen")
    p.add_argument("--reopen", action="store_true", help="Reopen phase K..8 (and T-09) safely under meta->session->queue locks")
    p.add_argument("--p8r-open", action="store_true", help="Idempotently open/resume optional T-09 P8R task after P1..P8 complete")
    p.add_argument("--session-id", dest="session_id", help="Explicit STRIDE session ID for coupled FSM/queue transitions")
    p.add_argument("--root", help="Explicit project root for coupled FSM/queue transitions")
    p.add_argument("--reason", help="Reason for block/skip")
    p.add_argument("--artifact", help="Output artifact path (for --complete)")
    p.add_argument("--force", action="store_true", help="Override safety checks")
    return p


@contextlib.contextmanager
def _state_lock(path: Path):
    """Serialize load-modify-save cycles across threads and processes using LOCK_ORDER_HIERARCHY."""
    _assert_safe_state_path(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(f".{path.name}.lock")
    _assert_safe_state_path(lock)
    lock_key = str(lock.resolve())
    reg = _shared_lock_registry()
    with reg["guard"]:
        rlock = reg["rlocks"].setdefault(lock_key, threading.RLock())
    depths = reg["depths"]
    state_key = (os.getpid(), threading.get_ident(), lock_key)
    with rlock:
        depth = depths.get(state_key, 0)
        if depth > 0:
            depths[state_key] = depth + 1
            try:
                yield
            finally:
                depths[state_key] -= 1
            return

        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(lock, flags, 0o644)
        except OSError as exc:
            _die(f"cannot open the lock file {lock}: {exc.strerror}")
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            else:
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        except OSError as exc:
            os.close(fd)
            _die(f"could not lock {lock} (another writer holds it?): {exc.strerror}")
        depths[state_key] = 1
        try:
            yield
        finally:
            depths.pop(state_key, None)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                else:
                    os.lseek(fd, 0, 0)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)


def _import_phase_data():
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import phase_data
    return phase_data


def _resolve_session_layout(state_path: Path, explicit_root: "str | None", explicit_sid: "str | None"):
    session_file = state_path.parent / "_session.yaml"
    if state_path.parent.parent.name == ".phase_working" and state_path.parent.parent.parent.name == "Risk_Assessment_Report":
        project_root = Path(explicit_root) if explicit_root else state_path.parent.parent.parent.parent
        meta_file = state_path.parent.parent / "_session_meta.yaml"
    else:
        project_root = Path(explicit_root) if explicit_root else state_path.parent.parent.parent
        meta_file = session_file.parent.parent / "_session_meta.yaml"
    sid = explicit_sid or state_path.parent.name
    return project_root, sid, session_file, meta_file


def _bind_session_identity(
    state_path: Path,
    explicit_root: "str | None",
    explicit_sid: "str | None",
    state: "dict | None" = None,
    sess: "dict | None" = None,
):
    """Enforce single session identity across queue path, --root, --session-id, queue state, and _session.yaml."""
    project_root, sid_guess, session_file, meta_file = _resolve_session_layout(
        state_path, explicit_root, explicit_sid
    )
    managed_layout = (
        state_path.parent.parent.name == ".phase_working"
        and state_path.parent.parent.parent.name == "Risk_Assessment_Report"
    )
    dir_sid = state_path.parent.name if managed_layout else None
    if managed_layout and explicit_root:
        derived_root = state_path.parent.parent.parent.parent
        if Path(explicit_root).resolve() != derived_root.resolve():
            _die(
                f"Project root mismatch: --root {explicit_root!r} does not match queue root {str(derived_root)!r}"
            )
    id_sources = {}
    if dir_sid:
        id_sources["queue_dir"] = dir_sid
    if explicit_sid:
        id_sources["--session-id"] = str(explicit_sid)
    if isinstance(state, dict) and state.get("session"):
        id_sources["queue.session"] = str(state["session"])
    if isinstance(sess, dict) and sess.get("session_id"):
        id_sources["_session.session_id"] = str(sess["session_id"])
    unique_ids = set(id_sources.values())
    if len(unique_ids) > 1:
        _die(f"Session identity mismatch across coupled artifacts: {id_sources}")
    sid = next(iter(unique_ids), sid_guess)
    return project_root, sid, session_file, meta_file


def _restore_session_and_meta(
    phase_data_mod,
    session_file: Path,
    meta_file: Path,
    prior_sess_bytes: "bytes | None",
    prior_meta_bytes: "bytes | None",
    project_root: str,
) -> None:
    """Restore pre-transaction _session.yaml and _session_meta.yaml snapshots under held locks."""
    if prior_sess_bytes is not None and not session_file.is_symlink():
        prev_sess = phase_data_mod.safe_load_yaml_bounded(prior_sess_bytes.decode("utf-8"))
        phase_data_mod._atomic_dump_yaml(session_file, prev_sess, sort_keys=False)
    if prior_meta_bytes is not None and not meta_file.is_symlink():
        prev_meta = phase_data_mod.safe_load_yaml_bounded(prior_meta_bytes.decode("utf-8"))
        phase_data_mod._save_session_meta(project_root, prev_meta)


def _reopen_coupled(state_path: Path, args: argparse.Namespace) -> None:
    if not state_path.exists():
        _die(f"Task queue file not found: {state_path}")
    raw_phase = getattr(args, "phase", None)
    if raw_phase is None and getattr(args, "id", None):
        m_id = re.match(r"^T-0?([1-8])$", str(args.id).strip().upper())
        if m_id:
            raw_phase = m_id.group(1)
    try:
        phase_num = int(str(raw_phase).strip())
    except (TypeError, ValueError):
        _die("--reopen requires integer --phase K in 1..8 (or --id T-01..T-08)")
    if phase_num < 1 or phase_num > 8:
        _die(f"--reopen --phase must be 1..8, got {phase_num}")

    project_root, sid_guess, session_file, meta_file = _bind_session_identity(
        state_path, getattr(args, "root", None), getattr(args, "session_id", None)
    )
    phase_data = _import_phase_data()
    meta_ctx = phase_data._file_lock(meta_file) if meta_file.parent.exists() else contextlib.nullcontext()
    sess_ctx = phase_data._file_lock(session_file) if session_file.exists() else contextlib.nullcontext()
    # Canonical LOCK_ORDER_HIERARCHY: meta -> session -> queue
    with meta_ctx:
        with sess_ctx:
            with _state_lock(state_path):
                state = load_state(state_path)
                has_sess = session_file.exists() and not session_file.is_symlink()
                prior_sess_bytes = phase_data._safe_read_bytes(session_file) if has_sess else None
                prior_sess = phase_data.safe_load_yaml_bounded(prior_sess_bytes.decode("utf-8")) if prior_sess_bytes else None
                prior_meta_bytes = (
                    phase_data._safe_read_bytes(meta_file)
                    if (meta_file.exists() and not meta_file.is_symlink())
                    else None
                )
                project_root, sid, _, _ = _bind_session_identity(
                    state_path, getattr(args, "root", None), getattr(args, "session_id", None),
                    state=state, sess=prior_sess,
                )
                candidate = copy.deepcopy(state)
                reopened = reopen_queue_tasks(candidate, phase_num, include_p8r=True, command="--reopen")
                if has_sess:
                    def _revoke_sess(fresh_sess: dict) -> dict:
                        cur_completed = list(fresh_sess.get("phases_completed") or [])
                        new_completed = [p for p in cur_completed if int(p) < phase_num]
                        cur_cursor = int(fresh_sess.get("current_phase", phase_num) or phase_num)
                        ext_st = dict(fresh_sess.get("extraction_status") or {})
                        for q in range(phase_num, 9):
                            if f"phase{q}" in ext_st and isinstance(ext_st[f"phase{q}"], dict):
                                ext_st[f"phase{q}"] = dict(ext_st[f"phase{q}"], phase_end_completed=False)
                        upd = {
                            "phases_completed": new_completed,
                            "current_phase": min(cur_cursor, phase_num),
                            "extraction_status": ext_st,
                        }
                        if fresh_sess.get("status") in ("completed", "p8_completed_p8r_pending"):
                            upd["status"] = "in_progress"
                            upd["ended_at"] = None
                        return upd

                    upd_res = phase_data.update_session(str(project_root), _revoke_sess, session_id=sid)
                    if upd_res.get("status") != "success":
                        _die(upd_res.get("error", "Failed to revoke session state during --reopen"))
                if reopened:
                    try:
                        _facade_save_state(state_path, candidate)
                    except BaseException:
                        _restore_session_and_meta(
                            phase_data, session_file, meta_file, prior_sess_bytes, prior_meta_bytes, str(project_root)
                        )
                        raise
                state = candidate
    mirror = reconcile_host_mirror_projection(state, context_label=f"reopen-p{phase_num}")
    print(f"Reopened from phase {phase_num}: tasks={reopened or ['(already pending)']} host_mirror={mirror['counts']}")


def _p8r_open_coupled(state_path: Path, args: argparse.Namespace) -> None:
    if not state_path.exists():
        _die(f"Task queue file not found: {state_path}")
    project_root, sid_guess, session_file, meta_file = _bind_session_identity(
        state_path, getattr(args, "root", None), getattr(args, "session_id", None)
    )
    phase_data = _import_phase_data()
    meta_ctx = phase_data._file_lock(meta_file) if meta_file.parent.exists() else contextlib.nullcontext()
    sess_ctx = phase_data._file_lock(session_file) if session_file.exists() else contextlib.nullcontext()
    # Canonical LOCK_ORDER_HIERARCHY: meta -> session -> queue
    with meta_ctx:
        with sess_ctx:
            with _state_lock(state_path):
                state = load_state(state_path)
                has_sess = session_file.exists() and not session_file.is_symlink()
                prior_sess_bytes = phase_data._safe_read_bytes(session_file) if has_sess else None
                sess = phase_data.safe_load_yaml_bounded(prior_sess_bytes.decode("utf-8")) if prior_sess_bytes else None
                prior_meta_bytes = (
                    phase_data._safe_read_bytes(meta_file)
                    if (meta_file.exists() and not meta_file.is_symlink())
                    else None
                )
                project_root, sid, _, _ = _bind_session_identity(
                    state_path, getattr(args, "root", None), getattr(args, "session_id", None),
                    state=state, sess=sess,
                )
                if has_sess:
                    if not sess:
                        _die(f"Cannot --p8r-open: session not found ({sid})")
                    missing = [p for p in range(1, 9) if p not in set(sess.get("phases_completed") or [])]
                    if missing:
                        _die(f"Cannot --p8r-open: prerequisite phases incomplete: {missing}")
                candidate = copy.deepcopy(state)
                try:
                    outcome = p8r_open_queue_task(candidate)
                except ValueError as exc:
                    _die(str(exc))
                if has_sess and outcome in ("activated", "already_active"):
                    upd_res = phase_data.update_session(
                        str(project_root),
                        lambda fs: {"p8r_enabled": True, "status": "p8_completed_p8r_pending", "ended_at": None}
                        if fs.get("status") in ("completed", "p8_completed_p8r_pending")
                        else {"p8r_enabled": True},
                        session_id=sid,
                    )
                    if upd_res.get("status") != "success":
                        _die(upd_res.get("error", "Failed to update session state during --p8r-open"))
                if outcome == "activated":
                    try:
                        _facade_save_state(state_path, candidate)
                    except BaseException:
                        _restore_session_and_meta(
                            phase_data, session_file, meta_file, prior_sess_bytes, prior_meta_bytes, str(project_root)
                        )
                        raise
                state = candidate
    mirror = reconcile_host_mirror_projection(state, context_label="p8r-open")
    print(f"T-09 P8R open: {outcome} host_mirror={mirror['counts']}")


def _complete_t09_coupled(parser, args, state_path: Path) -> None:
    if not state_path.exists():
        _die(f"Task queue file not found: {state_path}")
    project_root, sid_guess, session_file, meta_file = _bind_session_identity(
        state_path, getattr(args, "root", None), getattr(args, "session_id", None)
    )
    has_session = session_file.exists() and not session_file.is_symlink()
    if not has_session:
        with _state_lock(state_path):
            state = load_state(state_path)
            do_complete(args, state)
            _facade_save_state(state_path, state)
        return

    phase_data = _import_phase_data()
    meta_ctx = phase_data._file_lock(meta_file) if meta_file.parent.exists() else contextlib.nullcontext()
    # Canonical LOCK_ORDER_HIERARCHY: meta -> session -> queue (never queue -> meta)
    with meta_ctx:
        with phase_data._file_lock(session_file):
            with _state_lock(state_path):
                state = load_state(state_path)
                prior_sess = phase_data._safe_load_yaml_unique(session_file) or {}
                project_root, sid, _, _ = _bind_session_identity(
                    state_path, getattr(args, "root", None), getattr(args, "session_id", None),
                    state=state, sess=prior_sess,
                )
                if not _is_stride_workflow(state):
                    do_complete(args, state)
                    _facade_save_state(state_path, state)
                    return

                candidate = copy.deepcopy(state)
                capture = io.StringIO()
                with contextlib.redirect_stdout(capture):
                    do_complete(args, candidate)
                for task in candidate.get("tasks", {}).values():
                    if task["status"] != "active" and task.get("phase") is not None:
                        task["phase"] = None
                if violations := state_violations(candidate):
                    old_keys = {v.key for v in state_violations(load_raw_state(state_path))} if state_path.exists() else set()
                    added = [v.message for v in violations if v.key not in old_keys]
                    if added:
                        _print_violations(added)
                        _die("refusing to save inconsistent task queue")

                prior_status = prior_sess.get("status", "p8_completed_p8r_pending")
                prior_ended_at = prior_sess.get("ended_at")
                if meta_file.exists():
                    try:
                        prior_meta = phase_data._load_session_meta(str(project_root), strict=True) or {}
                    except (ValueError, yaml.YAMLError, IOError, OSError) as exc:
                        _die(f"corrupted or invalid _session_meta.yaml: {exc}")
                else:
                    prior_meta = {}
                prior_entry = next(
                    (copy.deepcopy(s) for s in (prior_meta.get("sessions") or []) if isinstance(s, dict) and s.get("session_id") == sid),
                    None,
                )
                prior_current = (
                    copy.deepcopy(prior_meta.get("current_session"))
                    if isinstance(prior_meta.get("current_session"), dict) and prior_meta["current_session"].get("session_id") == sid
                    else None
                )
                prior_last_completed = prior_meta.get("last_completed")

                fin = phase_data.finalize_p8r_session(str(project_root), session_id=sid)
                if fin.get("status") != "success":
                    _die(fin.get("error", "P8R session finalization failed"))
                try:
                    _facade_save_state(state_path, candidate)
                except BaseException:
                    # Guarded if-still-owned rollback inside held meta->session locks
                    cur_sess = phase_data._safe_load_yaml_unique(session_file) or {}
                    still_owned = phase_data._rollback_completed_session_if_owned(cur_sess)
                    if still_owned:
                        cur_sess["status"] = prior_status
                        if prior_ended_at is None:
                            cur_sess.pop("ended_at", None)
                        else:
                            cur_sess["ended_at"] = prior_ended_at
                        cur_sess["last_updated"] = datetime.now().isoformat()
                        phase_data._atomic_dump_yaml(session_file, cur_sess, sort_keys=False)
                        if meta_file.exists() and not meta_file.is_symlink():
                            cur_meta = phase_data._load_session_meta(str(project_root))
                            if isinstance(cur_meta, dict) and prior_entry is not None:
                                sessions_list = cur_meta.get("sessions") or []
                                reverted_meta = False
                                for item in sessions_list:
                                    if isinstance(item, dict) and item.get("session_id") == sid:
                                        if item.get("status") == "completed" and set(range(1, 9)).issubset(set(item.get("phases_completed") or [])):
                                            item["status"] = prior_entry.get("status", "in_progress")
                                            item["ended_at"] = prior_entry.get("ended_at")
                                            reverted_meta = True
                                        break
                                if reverted_meta and cur_meta.get("current_session") is None and prior_current is not None:
                                    cur_meta["current_session"] = copy.deepcopy(prior_current)
                                if cur_meta.get("last_completed") == sid:
                                    cur_meta["last_completed"] = prior_last_completed
                                phase_data._save_session_meta(str(project_root), cur_meta)
                    raise
                if capture.getvalue():
                    sys.stdout.write(capture.getvalue())


QUERIES = ("next", "summary", "graph", "check_convergence", "verify")


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    state_path = Path(args.state)
    ops = [
        m
        for m in (
            "init",
            "seed_stride",
            "register",
            "start",
            "complete",
            "block",
            "skip",
            "unblock",
            "pause",
            "set_phase",
            "reopen",
            "p8r_open",
            *QUERIES,
        )
        if getattr(args, m, False)
    ]
    if args.goal is not None and not args.init:
        ops.append("goal")
    if len(ops) > 1:
        _die("one operation per call; got " + " ".join("--" + m.replace("_", "-") for m in ops))
    if ops and ops[0] in QUERIES:
        _main(parser, args)
        return
    if args.seed_stride:
        session_id = args.session or state_path.parent.name or "STRIDE-SESSION"
        seed_stride_session_tasks(
            state_path,
            session_id=session_id,
            project_name=args.project,
            detailed=args.detailed,
            force=args.force,
        )
        print(f"Seeded STRIDE task queue: {state_path} ({8 + int(args.detailed)} tasks)")
        return
    if not state_path.parent.is_dir():
        _die(f"state directory does not exist: {state_path.parent}")
    # Coupled cross-file operations MUST dispatch before queue-only _state_lock (LOCK_ORDER_HIERARCHY)
    if args.reopen:
        _reopen_coupled(state_path, args)
        return
    if args.p8r_open:
        _p8r_open_coupled(state_path, args)
        return
    if args.complete and args.id == "T-09":
        _complete_t09_coupled(parser, args, state_path)
        return
    with _state_lock(state_path):
        _main(parser, args)
    if args.set_phase:
        resolved = _resolve_phase_arg(args.phase) or args.phase[:2]
        code = _print_phase_entry(resolved[:2])
        if code:
            sys.exit(code)


def _main(parser, args) -> None:
    state_path = Path(args.state)
    if args.init:
        do_init(args)
        return

    if args.verify:
        sys.exit(0 if report_verification(load_raw_state(state_path), announce=True) else 1)

    if not any(getattr(args, q) for q in QUERIES) and not state_path.exists():
        _die(f"Task queue file not found: {state_path}\nUse --init to create one.")

    state = load_raw_state(state_path) if any(getattr(args, q) for q in QUERIES) else load_state(state_path)

    if args.register:
        do_register(args, state)
        _facade_save_state(state_path, state)
    elif args.start:
        do_start(args, state)
        _facade_save_state(state_path, state)
    elif args.complete:
        do_complete(args, state)
        _facade_save_state(state_path, state)
    elif args.block:
        do_block(args, state)
        _facade_save_state(state_path, state)
    elif args.skip:
        do_skip(args, state)
        _facade_save_state(state_path, state)
    elif args.unblock:
        do_unblock(args, state)
        _facade_save_state(state_path, state)
    elif args.pause:
        do_pause(args, state)
        _facade_save_state(state_path, state)
    elif args.set_phase:
        do_set_phase(args, state)
        _facade_save_state(state_path, state)
    elif args.next:
        do_next(state)
    elif args.summary:
        do_summary(state)
    elif args.graph:
        do_graph(state)
    elif args.check_convergence:
        do_check_convergence(state)
    elif args.goal is not None:
        do_set_goal(args, state)
        _facade_save_state(state_path, state)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
