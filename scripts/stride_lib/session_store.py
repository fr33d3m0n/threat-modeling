# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Multi-session index, _session.yaml lifecycle, legacy migration, and P8R finalization."""

import contextlib
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import yaml

from stride_lib.io_safe import (
    SCHEMA_VERSION,
    SESSION_SCHEMA_VERSION,
    _evict_phase_cache,
    _safe_load_yaml_unique,
    _safe_read_bytes,
    _unwrap_blocks,
    safe_load_yaml_bounded,
)
from stride_lib.locks import _file_lock
from stride_lib.paths import (
    _safe_session_dir,
    _safe_working_root,
    ensure_directories,
    get_current_session_dir,
    get_phase_data_dir,
    get_phase_working_dir,
)

_VR_ID_RE = re.compile(r"^VR-\d{3,}$")


def _atomic_dump_fallback(target_path: Path, data: Any, sort_keys: bool = False) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    mode = target_path.stat().st_mode & 0o7777 if target_path.exists() else None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            dir=target_path.parent,
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
            encoding="utf-8",
        ) as f:
            tmp_path = Path(f.name)
            yaml.safe_dump(data, f, allow_unicode=True, default_flow_style=False, sort_keys=sort_keys)
            if mode is not None:
                os.fchmod(f.fileno(), mode)
        os.replace(tmp_path, target_path)
        _evict_phase_cache(target_path)
    finally:
        if tmp_path is not None:
            with contextlib.suppress(FileNotFoundError):
                tmp_path.unlink()


def _resolve_phase_data_mod():
    """Return active phase_data module whether imported or executed as __main__."""
    mod = sys.modules.get("phase_data")
    if mod is None:
        main_mod = sys.modules.get("__main__")
        if main_mod is not None and str(getattr(main_mod, "__file__", "")).endswith("phase_data.py"):
            mod = main_mod
    if mod is None:
        scripts_dir = str(Path(__file__).resolve().parent.parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import phase_data
        mod = phase_data
    return mod


def _call_atomic_dump_yaml(target_path: Path, data: Any, sort_keys: bool = False) -> None:
    mod = sys.modules.get("phase_data")
    if mod is None:
        main_mod = sys.modules.get("__main__")
        if main_mod is not None and str(getattr(main_mod, "__file__", "")).endswith("phase_data.py"):
            mod = main_mod
    fn = getattr(mod, "_atomic_dump_yaml", _atomic_dump_fallback) if mod is not None else _atomic_dump_fallback
    fn(target_path, data, sort_keys=sort_keys)


def _generate_session_id(project_name: str) -> str:
    normalized = project_name.upper().replace("_", "-").replace(" ", "-")
    while "--" in normalized:
        normalized = normalized.replace("--", "-")
    normalized = normalized.strip("-")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{normalized}_{timestamp}"


def _detect_legacy_session(project_root: str) -> bool:
    phase_working = get_phase_working_dir(project_root)
    legacy_session = phase_working / "_session.yaml"
    legacy_data = phase_working / "phase_data"
    new_meta = phase_working / "_session_meta.yaml"
    return bool(legacy_session.exists() and legacy_data.exists() and not new_meta.exists())


def _load_session_meta(project_root: str, strict: bool = False) -> Optional[Dict]:
    meta_file = get_phase_working_dir(project_root) / "_session_meta.yaml"
    if not meta_file.exists():
        return None
    if meta_file.is_symlink():
        msg = f"Symlink _session_meta.yaml rejected: {meta_file}"
        if strict:
            raise ValueError(msg)
        print(f"Warning: {msg}", file=sys.stderr)
        return None
    try:
        data = _safe_load_yaml_unique(meta_file)
    except (ValueError, yaml.YAMLError, IOError, OSError) as e:
        if strict:
            raise ValueError(f"Failed to load _session_meta.yaml: {e}") from e
        print(f"Warning: {e}", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        msg = f"Corrupted or non-mapping _session_meta.yaml at {meta_file}"
        if strict:
            raise ValueError(msg)
        print(f"Warning: {msg}", file=sys.stderr)
        return None
    if "sessions" in data and data["sessions"] is not None and not isinstance(data["sessions"], list):
        msg = f"Invalid sessions list in _session_meta.yaml at {meta_file}"
        if strict:
            raise ValueError(msg)
        print(f"Warning: {msg}", file=sys.stderr)
        return None
    if strict:
        if "sessions" not in data or not isinstance(data["sessions"], list):
            raise ValueError(f"Missing or non-list 'sessions' key in _session_meta.yaml at {meta_file}")
        seen_sids: Set[str] = set()
        for item in data["sessions"]:
            if not isinstance(item, dict) or not item.get("session_id"):
                raise ValueError(f"Invalid session entry in _session_meta.yaml at {meta_file}")
            sid_val = str(item["session_id"])
            if sid_val in seen_sids:
                raise ValueError(f"Duplicate session_id {sid_val!r} in _session_meta.yaml at {meta_file}")
            seen_sids.add(sid_val)
    return data


def _save_session_meta(project_root: str, meta: Dict) -> None:
    phase_working = get_phase_working_dir(project_root)
    meta_file = phase_working / "_session_meta.yaml"
    _call_atomic_dump_yaml(meta_file, meta, sort_keys=False)


def _update_session_meta(
    project_root: str,
    session_id: str,
    project_name: str,
    action: str,
    current_phase: Optional[int] = None,
    phases_completed: Optional[List[int]] = None,
) -> None:
    meta_file = _safe_working_root(project_root) / "_session_meta.yaml"
    if meta_file.is_symlink():
        raise ValueError(f"Symlink _session_meta.yaml rejected: {meta_file}")
    with _file_lock(meta_file):
        now = datetime.now().isoformat()
        meta = _load_session_meta(project_root, strict=True)
        if meta is None:
            meta = {
                "schema_version": SESSION_SCHEMA_VERSION,
                "project_name": project_name,
                "current_session": None,
                "sessions": [],
                "last_completed": None,
            }
        elif meta.get("sessions") is None:
            meta["sessions"] = []
        if project_name:
            meta["project_name"] = project_name

        matching_entries = [
            s for s in meta.get("sessions", [])
            if isinstance(s, dict) and s.get("session_id") == session_id
        ]
        if action == "create":
            if matching_entries:
                raise ValueError(f"Session {session_id!r} already exists in _session_meta.yaml index")
            session_entry = None
        else:
            if len(matching_entries) != 1:
                raise ValueError(
                    f"Session {session_id!r} requires exactly 1 entry in _session_meta.yaml index for action {action!r}, found {len(matching_entries)}"
                )
            session_entry = matching_entries[0]

        if action == "create":
            new_entry = {
                "session_id": session_id,
                "status": "in_progress",
                "phases_completed": phases_completed or [],
                "started_at": now,
                "ended_at": None,
            }
            meta["sessions"].append(new_entry)
            meta["current_session"] = {
                "session_id": session_id,
                "status": "in_progress",
                "current_phase": current_phase or 1,
                "started_at": now,
            }
        elif action == "resume":
            if session_entry:
                session_entry["status"] = "in_progress"
                meta["current_session"] = {
                    "session_id": session_id,
                    "status": "in_progress",
                    "current_phase": current_phase or (session_entry.get("phases_completed", [])[-1] + 1 if session_entry.get("phases_completed") else 1),
                    "started_at": session_entry.get("started_at", now),
                }
        elif action == "update":
            if session_entry:
                if phases_completed is not None:
                    session_entry["phases_completed"] = sorted(list(set(phases_completed)))
                if current_phase is not None and isinstance(meta.get("current_session"), dict) and meta["current_session"].get("session_id") == session_id:
                    meta["current_session"]["current_phase"] = current_phase
                if session_entry.get("status") in ("completed", "p8_completed_p8r_pending") and phases_completed is not None and 8 not in phases_completed:
                    session_entry["status"] = "in_progress"
                    session_entry["ended_at"] = None
                    meta["current_session"] = {
                        "session_id": session_id,
                        "status": "in_progress",
                        "current_phase": current_phase or 1,
                        "started_at": session_entry.get("started_at", now),
                    }
                    if meta.get("last_completed") == session_id:
                        meta["last_completed"] = None
                elif isinstance(meta.get("current_session"), dict) and meta["current_session"].get("session_id") == session_id:
                    if meta["current_session"].get("status") == "p8_completed_p8r_pending" and phases_completed is not None and 8 in phases_completed:
                        pass
                    else:
                        meta["current_session"]["status"] = "in_progress"
        elif action == "complete_pending_p8r":
            if session_entry:
                session_entry["status"] = "in_progress"
                session_entry["ended_at"] = None
                if phases_completed is not None:
                    session_entry["phases_completed"] = sorted(list(set(phases_completed)))
                started_ts = session_entry.get("started_at", now)
            else:
                started_ts = now
            cur_obj = meta.get("current_session") if isinstance(meta.get("current_session"), dict) else {}
            meta["current_session"] = {
                "session_id": session_id,
                "status": "p8_completed_p8r_pending",
                "current_phase": min(int(current_phase or 8), 8),
                "started_at": cur_obj.get("started_at", started_ts) if cur_obj.get("session_id") == session_id else started_ts,
            }
            if meta.get("last_completed") == session_id:
                meta["last_completed"] = None
        elif action == "complete":
            if session_entry:
                session_entry["status"] = "completed"
                session_entry["ended_at"] = now
                if phases_completed is not None:
                    session_entry["phases_completed"] = sorted(list(set(phases_completed)))
                meta["last_completed"] = session_id
                if isinstance(meta.get("current_session"), dict) and meta["current_session"].get("session_id") == session_id:
                    meta["current_session"] = None
        elif action == "abort":
            if session_entry:
                session_entry["status"] = "aborted"
                session_entry["ended_at"] = now
                if isinstance(meta.get("current_session"), dict) and meta["current_session"].get("session_id") == session_id:
                    meta["current_session"] = None

        mod = _resolve_phase_data_mod()
        save_meta_fn = getattr(mod, "_save_session_meta", _save_session_meta) if mod is not None else _save_session_meta
        save_meta_fn(project_root, meta)


def _call_update_session_meta(
    project_root: str,
    session_id: str,
    project_name: str,
    action: str,
    current_phase: Optional[int] = None,
    phases_completed: Optional[List[int]] = None,
):
    """Call _update_session_meta through the active phase_data module so monkeypatches apply."""
    mod = _resolve_phase_data_mod()
    fn = getattr(mod, "_update_session_meta", _update_session_meta) if mod is not None else _update_session_meta
    return fn(
        project_root,
        session_id,
        project_name,
        action,
        current_phase=current_phase,
        phases_completed=phases_completed,
    )


def check_session(project_root: str) -> Dict:
    """Check for incomplete sessions and return status."""
    result = {
        "has_incomplete": False,
        "incomplete_sessions": [],
        "current_session": None,
        "legacy_detected": False,
        "total_sessions": 0,
    }
    if _detect_legacy_session(project_root):
        result["legacy_detected"] = True
        legacy_session = get_phase_working_dir(project_root) / "_session.yaml"
        try:
            legacy_data = _safe_load_yaml_unique(legacy_session)
            if legacy_data:
                result["has_incomplete"] = True
                result["incomplete_sessions"].append({
                    "session_id": legacy_data.get("session_id", "legacy"),
                    "type": "legacy",
                    "project_name": legacy_data.get("project_name"),
                    "current_phase": legacy_data.get("current_phase", 1),
                    "phases_completed": legacy_data.get("phases_completed", []),
                    "started_at": legacy_data.get("started_at"),
                    "message": "Legacy single-file session detected. Use --migrate-session to upgrade.",
                })
        except (yaml.YAMLError, IOError) as e:
            print(f"Warning: {e}", file=sys.stderr)
        return result

    meta = _load_session_meta(project_root)
    if not meta:
        return result
    result["total_sessions"] = len(meta.get("sessions", []))
    if meta.get("current_session"):
        result["current_session"] = meta["current_session"]
    for session in meta.get("sessions", []):
        if session.get("status") in ("in_progress", "p8_completed_p8r_pending"):
            result["has_incomplete"] = True
            session_info = {
                "session_id": session.get("session_id"),
                "type": "multi_version",
                "phases_completed": session.get("phases_completed", []),
                "started_at": session.get("started_at"),
            }
            sid = session.get("session_id", "")
            try:
                session_dir = _safe_session_dir(project_root, sid)
                session_file = session_dir / "_session.yaml"
                if session_file.exists():
                    session_data = _safe_load_yaml_unique(session_file)
                    if session_data:
                        session_info["current_phase"] = session_data.get("current_phase", 1)
                        session_info["project_name"] = session_data.get("project_name")
            except (yaml.YAMLError, IOError, ValueError) as e:
                print(f"Warning: {e}", file=sys.stderr)
            result["incomplete_sessions"].append(session_info)
    return result


def _ensure_session_task_queue(
    session_dir: Path,
    session_id: str,
    project_name: str,
    phases_completed: Optional[List[int]] = None,
    detailed: bool = False,
) -> Path:
    task_queue_file = session_dir / "task_queue.yaml"
    scripts_dir = str(Path(__file__).resolve().parent.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import task_state
    from types import SimpleNamespace

    already_existed = task_queue_file.exists()
    state = task_state.seed_stride_session_tasks(
        task_queue_file,
        session_id=session_id,
        project_name=project_name,
        detailed=detailed,
        force=False,
    )
    if not already_existed and phases_completed:
        for p in sorted(set(phases_completed)):
            tid = f"T-0{p}"
            if tid in state.get("tasks", {}) and state["tasks"][tid].get("status") == "pending":
                task_state.do_start(SimpleNamespace(id=tid, force=True), state)
                for step in ("S1-THINKING", "S2-PLANNING", "S3-EXECUTING", "S4-REFLECTING"):
                    task_state.do_set_phase(SimpleNamespace(id=tid, phase=step, force=False), state)
                task_state.do_complete(SimpleNamespace(id=tid, force=False, artifact=None), state)
        task_state._facade_save_state(task_queue_file, state)
    return task_queue_file


def create_session(project_name: str, project_path: str, detailed: bool = False) -> Dict:
    phase_working = _safe_working_root(project_path)
    meta_file = phase_working / "_session_meta.yaml"
    if meta_file.is_symlink():
        raise ValueError(f"Symlink _session_meta.yaml rejected: {meta_file}")
    now = datetime.now().isoformat()

    with _file_lock(meta_file):
        session_id = _generate_session_id(project_name)
        suffix_num = 1
        base_id = session_id
        while (phase_working / session_id).exists():
            session_id = f"{base_id}_{suffix_num:03d}"
            suffix_num += 1
        dirs = ensure_directories(project_path, session_id)
        session_data = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id,
            "project_name": project_name,
            "project_path": project_path,
            "started_at": now,
            "created_fs_mtime_ns": dirs["session_dir"].stat().st_mtime_ns,
            "skill_version": SCHEMA_VERSION,
            "phases_completed": [],
            "current_phase": 1,
            "last_updated": now,
            "extraction_status": {f"phase{i}": {"extracted": False, "entities": 0} for i in range(1, 9)},
        }
        session_file = dirs["session_dir"] / "_session.yaml"
        with _file_lock(session_file):
            _call_atomic_dump_yaml(session_file, session_data, sort_keys=False)
        task_queue_file = _ensure_session_task_queue(
            dirs["session_dir"],
            session_id=session_id,
            project_name=project_name,
            detailed=detailed,
        )
        _call_update_session_meta(
            project_path,
            session_id,
            project_name,
            "create",
            current_phase=1,
            phases_completed=[],
        )

    return {
        "status": "success",
        "action": "create_session",
        "session_id": session_id,
        "session_dir": str(dirs["session_dir"]),
        "data_dir": str(dirs["phase_data"]),
        "reports_dir": str(dirs.get("reports_dir", dirs["session_dir"] / "reports")),
        "task_queue_file": str(task_queue_file),
        "project_name": project_name,
        "message": f"Session created: {session_id}",
    }


def resume_session(project_root: str, session_id: Optional[str] = None) -> Dict:
    check_result = check_session(project_root)
    if not check_result["has_incomplete"]:
        return {"status": "error", "action": "resume_session", "message": "No incomplete sessions found to resume."}
    if check_result["legacy_detected"] and not session_id:
        return {
            "status": "error",
            "action": "resume_session",
            "message": "Legacy session detected. Use --migrate-session first to convert to new format.",
            "legacy_info": check_result["incomplete_sessions"][0] if check_result["incomplete_sessions"] else None,
        }
    target_session = None
    if session_id:
        for s in check_result["incomplete_sessions"]:
            if s["session_id"] == session_id:
                target_session = s
                break
        if not target_session:
            return {
                "status": "error",
                "action": "resume_session",
                "message": f"Session '{session_id}' not found or not incomplete.",
                "available_sessions": [s["session_id"] for s in check_result["incomplete_sessions"]],
            }
    else:
        incomplete = sorted(check_result["incomplete_sessions"], key=lambda x: x.get("started_at", ""), reverse=True)
        if incomplete:
            target_session = incomplete[0]
    if not target_session:
        return {"status": "error", "action": "resume_session", "message": "No resumable session found."}

    target_id = target_session["session_id"]
    session_dir = _safe_session_dir(project_root, target_id, require_exists=True)
    session_file = session_dir / "_session.yaml"
    session_data = None
    if session_file.exists():
        try:
            session_data = _safe_load_yaml_unique(session_file)
        except (ValueError, yaml.YAMLError, IOError) as e:
            print(f"Warning: {e}", file=sys.stderr)

    meta = _load_session_meta(project_root)
    if meta:
        cur_meta_sess = meta.get("current_session") if isinstance(meta.get("current_session"), dict) else {}
        is_p8r_pending = (
            (isinstance(session_data, dict) and session_data.get("status") == "p8_completed_p8r_pending")
            or (cur_meta_sess.get("session_id") == target_id and cur_meta_sess.get("status") == "p8_completed_p8r_pending")
        )
        meta_action = "complete_pending_p8r" if is_p8r_pending else "resume"
        for s in meta.get("sessions", []):
            if s.get("session_id") == target_id:
                current_phase = min(max(s.get("phases_completed", [0])) + 1, 8) if s.get("phases_completed") else 1
                break
        else:
            current_phase = target_session.get("current_phase", 1)
        _call_update_session_meta(
            project_root, target_id, target_session.get("project_name", ""), meta_action, current_phase=current_phase
        )

    completed = session_data.get("phases_completed", []) if session_data else target_session.get("phases_completed", [])
    proj_name = (session_data.get("project_name") if session_data else target_session.get("project_name")) or "PROJECT"
    task_queue_file = _ensure_session_task_queue(
        session_dir, session_id=target_id, project_name=proj_name, phases_completed=completed
    )
    return {
        "status": "success",
        "action": "resume_session",
        "session_id": target_id,
        "session_dir": str(session_dir),
        "task_queue_file": str(task_queue_file),
        "current_phase": session_data.get("current_phase") if session_data else target_session.get("current_phase", 1),
        "phases_completed": completed,
        "project_name": proj_name,
        "message": f"Session resumed: {target_id}",
    }


def migrate_legacy_session(project_root: str) -> Dict:
    if not _detect_legacy_session(project_root):
        return {"status": "error", "action": "migrate_legacy_session", "message": "No legacy session structure detected."}
    phase_working = get_phase_working_dir(project_root)
    legacy_session_file = phase_working / "_session.yaml"
    legacy_data_dir = phase_working / "phase_data"
    if legacy_session_file.is_symlink():
        return {"status": "error", "action": "migrate_legacy_session", "message": f"Symlink legacy session file rejected: {legacy_session_file}"}
    try:
        legacy_data = _safe_load_yaml_unique(legacy_session_file)
    except (yaml.YAMLError, IOError) as e:
        return {"status": "error", "action": "migrate_legacy_session", "message": f"Failed to read legacy session: {e}"}
    if not legacy_data:
        return {"status": "error", "action": "migrate_legacy_session", "message": "Legacy session file is empty."}

    project_name = legacy_data.get("project_name", "UNKNOWN")
    safe_project = re.sub(r"[^A-Za-z0-9-]+", "-", str(project_name).upper()).strip("-")[:30] or "UNKNOWN"
    legacy_session_id = legacy_data.get("session_id", "")
    if legacy_session_id and re.match(r"\d{8}[-_]\d{6}$", str(legacy_session_id)):
        timestamp = str(legacy_session_id).replace("-", "_")
    else:
        started_at = legacy_data.get("started_at", "")
        if started_at:
            try:
                dt = datetime.fromisoformat(str(started_at).replace("Z", "+00:00"))
                timestamp = dt.strftime("%Y%m%d_%H%M%S")
            except ValueError:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        else:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    new_session_id = f"{safe_project}_{timestamp}"
    dirs = ensure_directories(project_root, new_session_id)
    new_session_dir = dirs["session_dir"]
    new_data_dir = dirs["phase_data"]
    migrated_files = []
    if legacy_data_dir.exists() and not legacy_data_dir.is_symlink():
        for file_path in legacy_data_dir.glob("*.yaml"):
            if file_path.is_symlink():
                continue
            dest = new_data_dir / file_path.name
            shutil.copy2(file_path, dest)
            migrated_files.append(file_path.name)

    legacy_data["session_id"] = new_session_id
    legacy_data["migrated_from"] = "legacy"
    legacy_data["migrated_at"] = datetime.now().isoformat()
    new_session_file = new_session_dir / "_session.yaml"
    with _file_lock(new_session_file):
        _call_atomic_dump_yaml(new_session_file, legacy_data, sort_keys=False)

    phases_completed = legacy_data.get("phases_completed", [])
    current_phase = legacy_data.get("current_phase", 1)
    _ensure_session_task_queue(
        new_session_dir, session_id=new_session_id, project_name=project_name, phases_completed=phases_completed
    )
    _call_update_session_meta(
        project_root, new_session_id, project_name, "create", current_phase=current_phase, phases_completed=phases_completed
    )
    legacy_session_file.rename(phase_working / "_session.yaml.legacy")
    if legacy_data_dir.exists():
        legacy_data_dir.rename(phase_working / "phase_data.legacy")

    return {
        "status": "success",
        "action": "migrate_legacy_session",
        "old_session_id": legacy_session_id,
        "new_session_id": new_session_id,
        "session_dir": str(new_session_dir),
        "data_dir": str(new_data_dir),
        "files_migrated": migrated_files,
        "project_name": project_name,
        "phases_completed": phases_completed,
        "current_phase": current_phase,
        "message": f"Successfully migrated legacy session to {new_session_id}",
    }


def list_sessions(project_root: str) -> Dict:
    result = {
        "sessions": [],
        "current_session": None,
        "total": 0,
        "completed": 0,
        "in_progress": 0,
        "aborted": 0,
        "legacy_detected": False,
    }
    if _detect_legacy_session(project_root):
        result["legacy_detected"] = True
    meta = _load_session_meta(project_root)
    if not meta:
        result["message"] = "Only legacy session found. Use --migrate-session to upgrade." if result["legacy_detected"] else "No sessions found."
        return result
    result["current_session"] = meta.get("current_session")
    result["last_completed"] = meta.get("last_completed")
    for session in meta.get("sessions", []):
        session_info = {
            "session_id": session.get("session_id"),
            "status": session.get("status"),
            "phases_completed": session.get("phases_completed", []),
            "started_at": session.get("started_at"),
            "ended_at": session.get("ended_at"),
        }
        sid = session.get("session_id", "")
        try:
            session_dir = _safe_session_dir(project_root, sid)
            session_file = session_dir / "_session.yaml"
            if session_file.exists():
                session_data = safe_load_yaml_bounded(_safe_read_bytes(session_file).decode("utf-8"))
                if session_data:
                    session_info["project_name"] = session_data.get("project_name")
                    session_info["current_phase"] = session_data.get("current_phase")
        except (yaml.YAMLError, IOError, ValueError) as e:
            print(f"Warning: {e}", file=sys.stderr)
        result["sessions"].append(session_info)
        status = session.get("status", "")
        if status == "completed":
            result["completed"] += 1
        elif status in ("in_progress", "p8_completed_p8r_pending"):
            result["in_progress"] += 1
        elif status == "aborted":
            result["aborted"] += 1
    result["total"] = len(result["sessions"])
    return result


def init_session(project_name: str, project_path: str, force: bool = False, detailed: bool = False) -> Dict:
    _safe_working_root(project_path)
    check_result = check_session(project_path)
    if check_result["legacy_detected"] and not force:
        return {
            "status": "warning",
            "action": "init_session",
            "message": "Legacy session detected. Use --migrate-session to upgrade, or --force to create a new session.",
            "legacy_info": check_result["incomplete_sessions"][0] if check_result["incomplete_sessions"] else None,
            "hint": "Run with --force to ignore and create new session, or --migrate-session to upgrade legacy session.",
        }
    if check_result["has_incomplete"] and not check_result["legacy_detected"] and not force:
        return {
            "status": "warning",
            "action": "init_session",
            "message": f"Found {len(check_result['incomplete_sessions'])} incomplete session(s). Use --resume to continue or --force to start new.",
            "incomplete_sessions": [
                {
                    "session_id": s["session_id"],
                    "current_phase": s.get("current_phase", 1),
                    "phases_completed": s.get("phases_completed", []),
                }
                for s in check_result["incomplete_sessions"]
            ],
            "hint": "Run with --resume to continue incomplete session, or --force to start new session.",
        }
    result = create_session(project_name, project_path, detailed=detailed)
    result["action"] = "init_session"
    return result


def load_session(project_root: str, session_id: Optional[str] = None) -> Optional[Dict]:
    phase_working = get_phase_working_dir(project_root)
    if session_id:
        try:
            session_dir = _safe_session_dir(project_root, session_id)
        except ValueError:
            return None
        session_file = session_dir / "_session.yaml"
        if session_file.exists():
            try:
                return _safe_load_yaml_unique(session_file)
            except (ValueError, yaml.YAMLError, IOError) as e:
                print(f"Warning: {e}", file=sys.stderr)
                return None
        return None
    current_session_dir = get_current_session_dir(project_root)
    if current_session_dir:
        session_file = current_session_dir / "_session.yaml"
        if session_file.exists():
            try:
                return _safe_load_yaml_unique(session_file)
            except (ValueError, yaml.YAMLError, IOError) as e:
                print(f"Warning: {e}", file=sys.stderr)
    legacy_session_file = phase_working / "_session.yaml"
    if legacy_session_file.exists():
        try:
            data = _safe_load_yaml_unique(legacy_session_file)
            if data:
                data["_legacy"] = True
            return data
        except (ValueError, yaml.YAMLError, IOError) as e:
            print(f"Warning: {e}", file=sys.stderr)
    return None


def update_session(project_root: str, updates: Any, session_id: Optional[str] = None) -> Dict:
    phase_working = get_phase_working_dir(project_root)
    if session_id:
        try:
            session_dir = _safe_session_dir(project_root, session_id)
        except ValueError as e:
            return {"status": "error", "error": str(e)}
        session_file = session_dir / "_session.yaml"
    else:
        current_session_dir = get_current_session_dir(project_root)
        if current_session_dir:
            session_file = current_session_dir / "_session.yaml"
            session_id = current_session_dir.name
        else:
            session_file = phase_working / "_session.yaml"
    if not session_file.exists():
        return {"status": "error", "error": "Session not initialized. Run --init first."}
    meta_file = get_phase_working_dir(project_root) / "_session_meta.yaml"
    is_multi = bool(session_id and not session_file.parent.name.startswith("."))
    lock_ctx = _file_lock(meta_file) if is_multi else contextlib.nullcontext()

    try:
        with lock_ctx:
            with _file_lock(session_file):
                prev_session_bytes = _safe_read_bytes(session_file)
                session_data = _safe_load_yaml_unique(prev_session_bytes.decode("utf-8")) or {}
                computed_updates = updates(session_data) if callable(updates) else updates
                session_data.update(computed_updates)
                session_data["last_updated"] = datetime.now().isoformat()
                _call_atomic_dump_yaml(session_file, session_data, sort_keys=False)
            if is_multi:
                project_name = session_data.get("project_name", "")
                phases_completed = session_data.get("phases_completed", [])
                current_phase = session_data.get("current_phase")
                new_status = session_data.get("status", "")
                if new_status == "completed":
                    meta_action = "complete"
                elif new_status == "p8_completed_p8r_pending":
                    meta_action = "complete_pending_p8r"
                else:
                    meta_action = "update"
                try:
                    _call_update_session_meta(
                        project_root,
                        session_id,
                        project_name,
                        meta_action,
                        current_phase=current_phase,
                        phases_completed=phases_completed,
                    )
                except (ValueError, TypeError, AttributeError, yaml.YAMLError, IOError, OSError):
                    with _file_lock(session_file):
                        prev_loaded = _safe_load_yaml_unique(prev_session_bytes.decode("utf-8"))
                        _call_atomic_dump_yaml(session_file, prev_loaded, sort_keys=False)
                    raise
    except (ValueError, TypeError, AttributeError, yaml.YAMLError, IOError, OSError) as e:
        return {"status": "error", "error": f"Failed to update session: {e}"}

    return {"status": "success", "updated_fields": list(computed_updates.keys())}


def finalize_p8r_session(project_root: str, session_id: Optional[str] = None) -> Dict:
    sess = load_session(project_root, session_id)
    if not sess:
        return {"status": "error", "error": f"Cannot finalize P8R: session not found ({session_id})"}
    completed = set(sess.get("phases_completed", []) or [])
    missing_phases = [p for p in range(1, 9) if p not in completed]
    if missing_phases:
        return {"status": "error", "error": f"Cannot finalize P8R: prerequisite phase(s) incomplete: {missing_phases}"}
    try:
        data_dir = get_phase_data_dir(project_root, session_id)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    manifest_file = data_dir / "P8R_manifest.yaml"
    if not manifest_file.exists() or manifest_file.is_symlink():
        return {"status": "error", "error": f"Cannot finalize P8R: missing or invalid P8R_manifest.yaml at {manifest_file}"}
    try:
        manifest = _safe_load_yaml_unique(manifest_file)
    except (ValueError, yaml.YAMLError, OSError) as exc:
        return {"status": "error", "error": f"Cannot finalize P8R: invalid P8R_manifest.yaml: {exc}"}
    if not isinstance(manifest, dict):
        return {"status": "error", "error": "Cannot finalize P8R: P8R_manifest.yaml must be a YAML mapping"}
    schema_ver = str(manifest.get("schema_version", "") or "")
    if not schema_ver.startswith(SCHEMA_VERSION):
        return {"status": "error", "error": f"Cannot finalize P8R: P8R_manifest.yaml schema_version {schema_ver!r} must start with {SCHEMA_VERSION!r}"}
    manifest_sid = manifest.get("session_id")
    expected_sid = sess.get("session_id") or session_id
    if manifest_sid and expected_sid and str(manifest_sid) != str(expected_sid):
        return {"status": "error", "error": f"Cannot finalize P8R: P8R_manifest session_id {manifest_sid!r} does not match {expected_sid!r}"}
    count_check = manifest.get("count_check")
    if not isinstance(count_check, dict):
        return {"status": "error", "error": "Cannot finalize P8R: P8R_manifest missing required count_check block"}
    p6_vr_cnt = count_check.get("p6_vr_count")
    p8r_cnt = count_check.get("p8r_report_count")
    if (
        count_check.get("match") is not True
        or not isinstance(p6_vr_cnt, int)
        or isinstance(p6_vr_cnt, bool)
        or not isinstance(p8r_cnt, int)
        or isinstance(p8r_cnt, bool)
        or p6_vr_cnt < 0
        or p6_vr_cnt != p8r_cnt
    ):
        return {"status": "error", "error": f"Cannot finalize P8R: P8R_manifest count_check mismatch/invalid: {count_check}"}
    reports = manifest.get("reports")
    if not isinstance(reports, list) or len(reports) != p8r_cnt:
        return {"status": "error", "error": f"Cannot finalize P8R: P8R_manifest reports list length must equal p8r_report_count ({p8r_cnt})"}
    for rep in reports:
        if not isinstance(rep, dict) or not _VR_ID_RE.match(str(rep.get("vr_id", ""))):
            return {"status": "error", "error": f"Cannot finalize P8R: P8R_manifest report entry missing valid vr_id: {rep!r}"}
    xref = manifest.get("cross_reference_integrity")
    if xref is not None and (not isinstance(xref, dict) or any(v is False for v in xref.values())):
        return {"status": "error", "error": "Cannot finalize P8R: P8R_manifest cross_reference_integrity check failed"}

    mod = _resolve_phase_data_mod()
    load_phase_fn = getattr(mod, "load_phase_data")
    p6_data = load_phase_fn(6, project_root, session_id=expected_sid)
    if not p6_data:
        return {"status": "error", "error": "Cannot finalize P8R: P6_validated_risks data not found"}
    p6_blocks = _unwrap_blocks(p6_data)
    vr_root = p6_blocks.get("validated_risks", {})
    vr_items = (
        vr_root.get("risk_details", vr_root.get("risks", []))
        if isinstance(vr_root, dict) else (vr_root if isinstance(vr_root, list) else [])
    )
    if isinstance(vr_items, dict):
        vr_items = list(vr_items.values())
    p6_vr_ids = {
        str(r.get("id") or r.get("vr_id") or r.get("risk_id") or "").strip()
        for r in vr_items
        if isinstance(r, dict) and str(r.get("id") or r.get("vr_id") or r.get("risk_id") or "").strip()
    }
    if p6_vr_cnt != len(p6_vr_ids):
        return {"status": "error", "error": f"Cannot finalize P8R: P8R_manifest p6_vr_count ({p6_vr_cnt}) != P6 VR count ({len(p6_vr_ids)})"}

    manifest_vr_ids = set()
    seen_detailed_paths: Set[Path] = set()
    report_dir = Path(project_root) / "Risk_Assessment_Report"
    detailed_dir = report_dir / "detailed"
    if report_dir.is_symlink() or detailed_dir.is_symlink():
        return {"status": "error", "error": "Cannot finalize P8R: symlinked report directory rejected"}
    if not detailed_dir.is_dir():
        return {"status": "error", "error": f"Cannot finalize P8R: detailed directory missing at {detailed_dir}"}
    detailed_dir_resolved = detailed_dir.resolve()
    for rep in reports:
        vr_id = str(rep.get("vr_id", "")).strip()
        if vr_id in manifest_vr_ids:
            return {"status": "error", "error": f"Cannot finalize P8R: duplicate vr_id {vr_id!r} in P8R_manifest"}
        manifest_vr_ids.add(vr_id)
        fname = str(rep.get("filename") or rep.get("file") or rep.get("path") or "").strip()
        if not fname:
            return {"status": "error", "error": f"Cannot finalize P8R: report entry for {vr_id} missing filename"}
        cand = Path(fname)
        candidates = [cand] if cand.is_absolute() else [detailed_dir / fname, report_dir / fname]
        matched_file = next((c for c in candidates if c.exists() and not c.is_symlink() and c.is_file()), None)
        if matched_file is None:
            return {"status": "error", "error": f"Cannot finalize P8R: detailed VR report file missing or symlinked for {vr_id}: {fname}"}
        try:
            resolved_rep = matched_file.resolve()
            resolved_rep.relative_to(detailed_dir_resolved)
        except (OSError, ValueError):
            return {"status": "error", "error": f"Cannot finalize P8R: report path must reside under Risk_Assessment_Report/detailed/: {fname}"}
        if resolved_rep in seen_detailed_paths:
            return {"status": "error", "error": f"Cannot finalize P8R: duplicate physical report file reused across multiple VRs: {fname}"}
        seen_detailed_paths.add(resolved_rep)
    if manifest_vr_ids != p6_vr_ids:
        return {"status": "error", "error": f"Cannot finalize P8R: P8R_manifest vr_ids {sorted(manifest_vr_ids)} != P6 vr_ids {sorted(p6_vr_ids)}"}

    def _finalize_under_lock(fresh_sess: Dict[str, Any]) -> Dict[str, Any]:
        locked_completed = set(fresh_sess.get("phases_completed") or [])
        locked_missing = [p for p in range(1, 9) if p not in locked_completed]
        if locked_missing:
            raise ValueError(f"Cannot finalize P8R under lock: prerequisite phase(s) incomplete: {locked_missing}")
        return {"status": "completed", "ended_at": datetime.now().isoformat()}

    upd_fn = getattr(mod, "update_session", update_session) if mod is not None else update_session
    res = upd_fn(project_root, _finalize_under_lock, session_id=session_id)
    if res.get("status") == "success":
        res["session_id"] = expected_sid
        res["status_after"] = "completed"
    return res
