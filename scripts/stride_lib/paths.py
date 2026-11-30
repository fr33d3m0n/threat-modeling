# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Session working-root containment and directory layout resolution."""

import sys
from pathlib import Path
from typing import Dict, Optional

import yaml

from stride_lib.io_safe import _safe_load_yaml_unique


def get_phase_working_dir(project_root: str) -> Path:
    """Get the .phase_working directory path."""
    return Path(project_root) / "Risk_Assessment_Report" / ".phase_working"


def _validate_session_id(session_id: str) -> bool:
    """Validate session_id to prevent path traversal. Returns True if safe."""
    if not session_id:
        return False
    if ".." in session_id or "/" in session_id or "\\" in session_id:
        return False
    return True


def _safe_working_root(project_root: str) -> Path:
    """Validate Risk_Assessment_Report and .phase_working are non-symlinks contained inside project_root."""
    root_path = Path(project_root)
    report_root = root_path / "Risk_Assessment_Report"
    if report_root.is_symlink():
        raise ValueError(f"Symlink report root rejected: {report_root}")
    phase_working = report_root / ".phase_working"
    if phase_working.is_symlink():
        raise ValueError(f"Symlink phase_working rejected: {phase_working}")
    root_res = root_path.resolve()
    try:
        report_root.resolve().relative_to(root_res)
        phase_working.resolve().relative_to(root_res)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Working root escapes project root: {phase_working}") from exc
    return phase_working


def _safe_session_dir(project_root: str, session_id: str, require_exists: bool = False) -> Path:
    """Resolve session_id under phase_working rejecting path traversal and symlinks."""
    if not session_id or not _validate_session_id(session_id):
        raise ValueError(f"Invalid session_id rejected: {session_id!r}")
    phase_working = _safe_working_root(project_root)
    candidate = phase_working / session_id
    if candidate.is_symlink():
        raise ValueError(f"Symlink session directory rejected: {candidate}")
    try:
        candidate.resolve().relative_to(phase_working.resolve())
    except (OSError, ValueError) as exc:
        raise ValueError(f"Session path escapes working root: {session_id!r}") from exc
    if require_exists and not candidate.is_dir():
        raise FileNotFoundError(f"Session directory not found: {candidate}")
    return candidate


def _safe_subdir(parent: Path, name: str) -> Path:
    """Ensure child directory is not a symlink and resolves strictly inside parent."""
    if parent.is_symlink():
        raise ValueError(f"Symlink parent directory rejected: {parent}")
    child = parent / name
    if child.is_symlink():
        raise ValueError(f"Symlink subdirectory rejected: {child}")
    try:
        child.resolve().relative_to(parent.resolve())
    except (OSError, ValueError) as exc:
        raise ValueError(f"Subdirectory {child} escapes {parent}") from exc
    return child


def get_current_session_dir(project_root: str) -> Optional[Path]:
    """Get the current active session directory from _session_meta.yaml."""
    try:
        phase_working = _safe_working_root(project_root)
    except ValueError:
        return None
    meta_file = phase_working / "_session_meta.yaml"

    if not meta_file.exists() or meta_file.is_symlink():
        return None

    try:
        meta = _safe_load_yaml_unique(meta_file)
        if not isinstance(meta, dict):
            return None
        current_session = meta.get("current_session")
        if not isinstance(current_session, dict):
            return None
        session_id = current_session.get("session_id")
        if not session_id or not isinstance(session_id, str):
            return None
        session_dir = _safe_session_dir(project_root, session_id)
        if session_dir.is_dir():
            return session_dir
    except (yaml.YAMLError, IOError, ValueError) as e:
        print(f"Warning: Failed to read session metadata: {e}", file=sys.stderr)

    return None


def get_phase_data_dir(project_root: str, session_id: Optional[str] = None) -> Path:
    """Resolve the session-specific or current phase data directory."""
    phase_working = _safe_working_root(project_root)

    if session_id:
        return _safe_subdir(_safe_session_dir(project_root, session_id), "data")

    current_session_dir = get_current_session_dir(project_root)
    if current_session_dir:
        return _safe_subdir(current_session_dir, "data")

    legacy_path = phase_working / "phase_data"
    if legacy_path.exists():
        return _safe_subdir(phase_working, "phase_data")
    return _safe_subdir(phase_working, "data")


def ensure_directories(project_root: str, session_id: Optional[str] = None) -> Dict[str, Path]:
    """Ensure required report, working, session, data, and reports directories exist."""
    phase_working = _safe_working_root(project_root)
    session_dir = _safe_session_dir(project_root, session_id) if session_id else None
    data_dir = _safe_subdir(session_dir, "data") if session_dir else None
    reports_dir = _safe_subdir(session_dir, "reports") if session_dir else None

    report_dir = Path(project_root) / "Risk_Assessment_Report"
    report_dir.mkdir(parents=True, exist_ok=True)
    phase_working.mkdir(parents=True, exist_ok=True)

    if session_dir is not None and data_dir is not None and reports_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        reports_dir.mkdir(parents=True, exist_ok=True)
        return {
            "phase_working": phase_working,
            "session_dir": session_dir,
            "phase_data": data_dir,
            "reports_dir": reports_dir,
        }

    current_session_dir = get_current_session_dir(project_root)
    if current_session_dir:
        d_dir = current_session_dir / "data"
        d_dir.mkdir(parents=True, exist_ok=True)
        return {
            "phase_working": phase_working,
            "session_dir": current_session_dir,
            "phase_data": d_dir,
        }

    legacy_data = phase_working / "phase_data"
    if legacy_data.exists():
        return {"phase_working": phase_working, "phase_data": legacy_data}

    p_data = phase_working / "data"
    p_data.mkdir(parents=True, exist_ok=True)
    return {"phase_working": phase_working, "phase_data": p_data}
