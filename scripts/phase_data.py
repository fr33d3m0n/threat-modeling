#!/usr/bin/env python3
# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause

"""
Phase Data Manager for STRIDE Threat Modeling Workflow.

Manages structured data extraction, storage, and cross-phase querying
for the 8-phase threat modeling workflow.

Design Philosophy (per SKILL.md First Principles):
- Context is a shared resource: Script queries replace re-reading Markdown
- Claude is smart: LLM does analysis, script does data management
- Progressive disclosure: Query on-demand, don't preload
- Scripts are black boxes: Execution doesn't consume context, only output does
- Freedom matches task fragility: ID generation by script, descriptions by LLM

Primary Approach (Option C):
- LLM outputs Markdown with embedded ```yaml:{block_name} blocks
- This script extracts, validates, and stores structured data
- Cross-phase queries return focused summaries

Backup Approach (Option B):
- LLM outputs JSON directly (triggered by explicit prompt)
- This script stores JSON input as-is

Usage:
    # Extract YAML blocks from Markdown report
    python phase_data.py --extract P1-PROJECT-UNDERSTANDING.md --phase 1

    # Query phase data
    python phase_data.py --query --phase 1 --type entry_points
    python phase_data.py --query --phase 2 --element P-001
    python phase_data.py --query --phase 5 --threats-for-element P-013
    python phase_data.py --query --phase 1 --summary

    # Validate phase completion
    python phase_data.py --validate --phase 1
    python phase_data.py --validate --phase 2

    # Store JSON directly (Option B backup)
    python phase_data.py --store --phase 5 --input-json threats.json

    # Cross-phase aggregation
    python phase_data.py --aggregate --phases 1,2,5 --format summary

    # Initialize session
    python phase_data.py --init --project "OPEN-WEBUI" --path /path/to/project

Output: JSON format for integration with threat modeling workflow.
"""

import argparse
import contextlib
try:
    import fcntl
except ImportError:
    fcntl = None
    import msvcrt
import hashlib
from html.parser import HTMLParser
import json
import os
import re
import shlex
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Tuple
import yaml

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
sys.modules.setdefault("phase_data", sys.modules[__name__])

from stride_lib import (
    _LAST_EXTRACTED_CANONICAL_DIGEST,
    _PHASE_DATA_CACHE,
    _VALIDATION_DATA_OVERRIDE,
)
from stride_lib.io_safe import (
    MAX_YAML_ALIASES,
    MAX_YAML_BYTES,
    MAX_YAML_DEPTH,
    MAX_YAML_NODES,
    _PHASE_META_KEYS,
    _SafeUniqueLoader,
    _assert_safe_path,
    _check_explicit_mapping_keys,
    _check_unique_mapping_keys,
    _evict_phase_cache,
    _safe_load_yaml_unique,
    _safe_read_bytes,
    _unwrap_blocks,
    safe_load_yaml_bounded,
)
from stride_lib.locks import LOCK_ORDER_HIERARCHY, _file_lock, _shared_lock_registry
from stride_lib.paths import (
    _safe_session_dir,
    _safe_subdir,
    _safe_working_root,
    _validate_session_id,
    ensure_directories,
    get_current_session_dir,
    get_phase_data_dir,
    get_phase_working_dir,
)
from stride_lib.replay_fsm import (
    _compute_canonical_payload_sha256,
    _reopen_session_queue_if_managed,
    _rollback_completed_session_if_owned,
)
from stride_lib.session_store import (
    _call_update_session_meta,
    _detect_legacy_session,
    _ensure_session_task_queue,
    _generate_session_id,
    _load_session_meta,
    _save_session_meta,
    _update_session_meta,
    check_session,
    create_session,
    finalize_p8r_session,
    init_session,
    list_sessions,
    load_session,
    migrate_legacy_session,
    resume_session,
    update_session,
)
from stride_lib.validators import (
    PROSE_FALLBACK_REMOVED,
    collect_gap_refs_from_risk,
    extract_excluded_from_phase_data,
    extract_excluded_sets_from_p6,
    extract_threat_ids_from_phase_data,
    extract_vr_ids_from_phase_data,
    extract_vr_mapping_from_phase_data,
    validate_cp2_vr_threat_refs,
    validate_cp3_report_conservation,
)


# ============================================================================
# Configuration
# ============================================================================

SCHEMA_VERSION = "3.3.0"
SESSION_SCHEMA_VERSION = "3.3.0"  # Version for session management

# Standard YAML block names per phase (from WORKFLOW.md v2.2.2)
# NOTE: l1_coverage is EMBEDDED inside data_flows block, not extracted separately
# NOTE: P3/P4 blocks are output as Markdown tables, not YAML blocks (per WORKFLOW.md)
PHASE_BLOCKS = {
    1: ["module_inventory", "entry_point_inventory", "discovery_checklist"],
    2: ["dfd_elements", "data_flows", "interface_inventory", "data_flow_traces"],  # l1_coverage is embedded in data_flows
    3: ["trust_boundaries", "interfaces", "data_nodes", "cross_boundary_flows"],
    4: ["security_gaps", "design_matrix"],
    5: ["threat_inventory"],
    6: ["validated_risks", "attack_paths", "attack_chains", "poc_details"],
    7: ["mitigation_plan", "roadmap"],
}

# Required blocks per phase (validation gates)
# These are the minimum required blocks that MUST be present for validation to pass
REQUIRED_BLOCKS = {
    1: ["module_inventory", "entry_point_inventory", "discovery_checklist"],
    2: ["dfd_elements", "data_flows"],  # l1_coverage validated separately from data_flows content
    3: ["trust_boundaries"],  # interfaces, data_nodes, cross_boundary_flows are optional
    4: ["security_gaps"],     # design_matrix validated separately
    5: ["threat_inventory"],
    6: ["validated_risks"],   # attack_paths, poc_details validated separately
    7: ["mitigation_plan"],   # roadmap validated separately
}

# Phase dependency matrix for Phase End Protocol
# Defines what each phase requires from previous phases and how to query that data
PHASE_DEPENDENCIES = {
    1: {"requires": [], "query": None, "description": "Initial discovery - no dependencies"},
    2: {"requires": [1], "query": "--query --phase 1 --summary", "description": "Requires entry points from P1"},
    3: {"requires": [2], "query": "--query --phase 2 --summary", "description": "Requires DFD elements from P2"},
    4: {"requires": [1, 2, 3], "query": "--aggregate --phases 1,2,3 --format summary", "description": "Requires discovery, DFD, and trust boundaries"},
    5: {"requires": [2, 3, 4], "query": "--aggregate --phases 2,3,4 --format summary", "description": "Requires DFD, trust boundaries, and security gaps for STRIDE analysis"},
    6: {"requires": [5], "query": "--query --phase 5 --summary", "description": "Requires threat inventory from P5"},
    7: {"requires": [6], "query": "--query --phase 6 --summary", "description": "Requires validated risks from P6"},
    8: {"requires": [1, 2, 3, 4, 5, 6, 7], "query": "--aggregate --phases 1,2,3,4,5,6,7 --format summary", "description": "Requires all phases for final report"},
}

# Entry point types for discovery checklist validation (14 canonical types aligned with P1 & data-model)
ENTRY_POINT_TYPES = [
    "rest_api",
    "internal_api",
    "graphql",
    "websocket",
    "cron_jobs",
    "message_queue",
    "webhooks",
    "file_upload",
    "health_endpoints",
    "debug_endpoints",
    "llm_gateway",
    "model_endpoint",
    "rag_pipeline",
    "agent_tool",
]

# YAML block extraction pattern
# Matches ```yaml:{block_name} ... ``` blocks
YAML_BLOCK_PATTERN = re.compile(
    r'```yaml:([\w-]+)\s*\n(.*?)```',
    re.DOTALL | re.MULTILINE
)

# ============================================================================
# ID Format Validation Patterns (migrated from validate_count_conservation.py)
# ============================================================================

ID_PATTERNS = {
    # P1 Entity Patterns
    'module': re.compile(r'^M-\d{3}$'),                       # M-001
    'entry_point': re.compile(r'^EP-[A-Z]+-\d{3}$'),          # EP-API-001
    'finding': re.compile(r'^F-P[1-8]-\d{3}$'),              # F-P1-001

    # P2 DFD Element Patterns
    'external_interactor': re.compile(r'^EI-\d{3}$'),        # EI-001
    'process': re.compile(r'^P-\d{3}$'),                     # P-001
    'data_store': re.compile(r'^DS-\d{3}$'),                 # DS-001
    'data_flow': re.compile(r'^DF-\d{3}$'),                  # DF-001

    # P3 Trust Boundary Patterns
    'trust_boundary': re.compile(r'^TB-\d{3}$'),             # TB-001
    'interface': re.compile(r'^IF-\d{3}$'),                  # IF-001
    'data_node': re.compile(r'^DN-\d{3}$'),                  # DN-001

    # P4 Security Gap Patterns
    'security_gap': re.compile(r'^GAP-\d{3}$'),              # GAP-001

    # P5 Threat Patterns
    'threat': re.compile(r'^T-[STRIDE]-(?:[A-Z]+-)?[A-Z0-9]+-\d{3}-\d{3}$'),  # T-S-P-001-001 / T-S-EP-API-001-001
    'threat_alt': re.compile(r'^T-[STRIDE]-[A-Z]+\d+-\d{3}$'), # T-S-P1-001 (legacy format)

    # P6 Risk Patterns
    'validated_risk': re.compile(r'^VR-\d{3,}$'),            # VR-001 (L2: 3+ digits)
    'poc': re.compile(r'^POC-\d{3,}$'),                      # POC-001 (L2: 3+ digits)
    'attack_path': re.compile(r'^AP-\d{3,}$'),               # AP-001 (L2: 3+ digits)
    'attack_chain': re.compile(r'^AC-\d{3,}$'),              # AC-001 (L2: 3+ digits)

    # P7 Mitigation Patterns
    'mitigation': re.compile(r'^MIT-\d{3,}$'),               # MIT-001 (L2: 3+ digits)

    # Forbidden formats
    'forbidden_risk': re.compile(r'^RISK-\d+$'),              # RISK-001 (should be VR-xxx)
    'forbidden_threat': re.compile(r'^T-[STRIDE]-[A-Z]{3,}-\d{3}$'),  # T-E-RCE-001 (missing ElementID)
    'forbidden_mitigation': re.compile(r'^M-\d{3}$'),         # M-001 collision with Module
}

# Security design domains for P4 validation (16 domains per P4-SECURITY-DESIGN-REVIEW.md)
# Core Domains (01-10): AUTHN, AUTHZ, INPUT, OUTPUT, CLIENT, CRYPTO, LOG, ERROR, API, DATA
# Extended Domains (ext-11 to ext-16): INFRA, SUPPLY, AI, MOBILE, CLOUD, AGENT
SECURITY_DOMAINS = [
    # Core domains (01-10)
    "AUTHN", "AUTHZ", "INPUT", "OUTPUT", "CLIENT",
    "CRYPTO", "LOG", "ERROR", "API", "DATA",
    # Extended domains (ext-11 to ext-16)
    "INFRA", "SUPPLY", "AI", "MOBILE", "CLOUD", "AGENT"
]

# STRIDE categories for threat validation
STRIDE_CATEGORIES = ['S', 'T', 'R', 'I', 'D', 'E']

# STRIDE per Element Applicability Matrix
# Defines which STRIDE categories apply to each DFD element type
STRIDE_PER_ELEMENT = {
    "Process": ["S", "T", "R", "I", "D", "E"],  # All six categories
    "DataStore": ["T", "R", "I", "D"],          # Tampering, Repudiation, Info Disclosure, DoS
    "DataFlow": ["T", "I", "D"],                # Tampering, Info Disclosure, DoS
    "ExternalInteractor": ["S", "R"],           # Spoofing, Repudiation (as source)
}

# STRIDE per Interaction Matrix (Source → Target)
# Defines applicable STRIDE based on interaction type
STRIDE_PER_INTERACTION = {
    # (Source Type, Target Type) → Applicable STRIDE categories
    ("ExternalInteractor", "Process"): {
        "target": ["S", "T", "R", "I", "D", "E"],  # Full STRIDE on target
        "source": ["S", "R"],                      # External can spoof/repudiate
        "flow": ["T", "I", "D"],                   # Data in transit
    },
    ("ExternalInteractor", "DataStore"): {
        "target": ["T", "R", "I", "D"],
        "source": ["S", "R"],
        "flow": ["T", "I", "D"],
    },
    ("Process", "Process"): {
        "target": ["T", "R", "I", "D", "E"],
        "source": [],                              # Internal process, no spoofing
        "flow": ["T", "I", "D"],
    },
    ("Process", "DataStore"): {
        "target": ["T", "R", "I", "D"],
        "source": [],
        "flow": ["T", "I", "D"],
    },
    ("DataStore", "Process"): {
        "target": ["T", "I"],                     # Data poisoning, info leakage
        "source": [],
        "flow": ["T", "I"],
    },
}

# Trust boundary severity multipliers
BOUNDARY_SEVERITY_MULTIPLIERS = {
    "Internet_DMZ": 2.0,        # Public to DMZ
    "DMZ_Internal": 1.5,        # DMZ to internal network
    "Internal_Database": 1.8,   # Internal to data tier
    "SameTrustZone": 1.0,       # No boundary crossing
    "default": 1.2,             # Unknown boundary type
}

# Final reports that should contain VR entries (for CP3 validation)
FINAL_REPORTS = [
    'RISK-INVENTORY',
    'RISK-ASSESSMENT-REPORT',
    'MITIGATION-MEASURES',
    'PENETRATION-TEST-PLAN',
]


# ============================================================================
# Phase State Machine (YAML-First Enforcement)
# ============================================================================
# Enforces the principle: "YAML is data, Markdown is presentation"
# Reports MUST NOT be generated from LLM memory - they MUST read YAML data first

# Phase workflow states (per phase)
PHASE_STATES = {
    "pending": "Phase not started",
    "yaml_in_progress": "YAML data generation in progress",
    "yaml_completed": "YAML data file written and validated",
    "report_started": "Report generation started (YAML read required)",
    "report_completed": "Report generated from YAML data",
}

# Required YAML files per phase (these MUST exist before report generation)
PHASE_YAML_FILES = {
    1: ["P1_project_context.yaml"],
    2: ["P2_dfd_elements.yaml"],
    3: ["P3_boundary_context.yaml"],
    4: ["P4_security_gaps.yaml"],
    5: ["P5_threat_inventory.yaml"],
    6: ["P6_validated_risks.yaml"],
    7: ["P7_mitigation_plan.yaml"],
    # P8 aggregates from P1-P7, no primary YAML
}

# Required Markdown reports per phase (generated FROM YAML)
PHASE_REPORT_FILES = {
    1: ["P1-PROJECT-UNDERSTANDING.md"],
    2: ["P2-DFD-ANALYSIS.md"],
    3: ["P3-TRUST-BOUNDARY.md"],
    4: ["P4-SECURITY-REVIEW.md"],
    5: ["P5-STRIDE-THREATS.md"],
    6: ["P6-RISK-VALIDATION.md"],
    7: ["P7-MITIGATION-PLAN.md"],
    # P8 generates final reports
}

# Minimum required fields per phase YAML (for completeness validation)
# NOTE: Currently not referenced by validators (they use inline checks).
# Available for future centralized schema validation via load_phase_data().
YAML_REQUIRED_FIELDS = {
    1: {
        "P1_project_context.yaml": ["module_inventory", "entry_point_inventory"],
    },
    2: {
        "P2_dfd_elements.yaml": ["dfd_elements", "data_flows"],
    },
    3: {
        "P3_boundary_context.yaml": ["trust_boundaries"],
    },
    4: {
        "P4_security_gaps.yaml": ["security_gaps"],
    },
    5: {
        "P5_threat_inventory.yaml": ["threat_inventory"],
    },
    6: {
        "P6_validated_risks.yaml": ["validated_risks"],
    },
    7: {
        "P7_mitigation_plan.yaml": ["mitigation_plan"],
    },
}


# ============================================================================
# Directory Structure Management
# ============================================================================

def _atomic_dump_yaml(target_path: Path, data: Any, sort_keys: bool = False) -> None:
    """Atomically write YAML via same-directory temp file + os.replace and invalidate cache."""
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


# Session Management & Conservation Helpers (unpacked under stride_lib/)
# ============================================================================

# ============================================================================
# YAML Block Extraction (Option C - Primary Approach)
# ============================================================================

def extract_yaml_blocks(markdown_content: str) -> Dict[str, Any]:
    """
    Extract all ```yaml:{block_name} blocks from Markdown content.

    Returns:
        Dict mapping block_name to parsed YAML content
    """
    blocks = {}
    errors = []

    for match in YAML_BLOCK_PATTERN.finditer(markdown_content):
        block_name = match.group(1)
        yaml_content = match.group(2).strip()

        try:
            parsed = _safe_load_yaml_unique(yaml_content)
            if block_name in blocks:
                print(f"Warning: Duplicate YAML block '{block_name}' — later definition wins", file=sys.stderr)
            blocks[block_name] = parsed
        except (ValueError, yaml.YAMLError) as e:
            errors.append({
                "block": block_name,
                "error": str(e),
                "content_preview": yaml_content[:200] + "..." if len(yaml_content) > 200 else yaml_content
            })

    return {
        "blocks": blocks,
        "block_names": list(blocks.keys()),
        "count": len(blocks),
        "errors": errors,
    }


def extract_from_markdown(
    markdown_file: str,
    phase: int,
    project_root: str,
    session_id: Optional[str] = None,
    mark_complete: bool = True
) -> Dict:
    """
    Extract YAML blocks from a Markdown report and store them.

    Args:
        markdown_file: Path to the Markdown file
        phase: Phase number (1-8)
        project_root: Project root directory
        session_id: Optional session ID (uses current session if not specified)
        mark_complete: If True, mark phase as completed in session state (M9 fix)

    Returns:
        Extraction result with status and stored data info
    """
    # Resolve file path (accept project-root-relative paths cleanly before falling back to Risk_Assessment_Report/)
    md_path = Path(markdown_file)
    if not md_path.is_absolute():
        root_rel = Path(project_root) / markdown_file
        report_rel = Path(project_root) / "Risk_Assessment_Report" / markdown_file
        md_path = root_rel if root_rel.exists() else report_rel

    if md_path.is_symlink():
        return {"status": "error", "phase": phase, "error": f"Symlink markdown file rejected: {md_path}"}
    if not md_path.exists():
        return {"error": f"File not found: {md_path}"}

    # Read raw bytes via checked descriptor so source_sha256 matches raw on-disk bytes regardless of CRLF/LF
    try:
        raw_md_bytes = _safe_read_bytes(md_path, max_bytes=MAX_YAML_BYTES)
        content = raw_md_bytes.decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {"status": "error", "phase": phase, "error": f"Unsafe or unreadable markdown file {md_path}: {exc}"}

    extraction = extract_yaml_blocks(content)

    if extraction["errors"]:
        return {
            "status": "partial",
            "phase": phase,
            "errors": extraction["errors"],
            "blocks_extracted": extraction["count"],
        }

    if extraction["count"] == 0:
        return {
            "status": "warning",
            "phase": phase,
            "message": "No YAML blocks found in Markdown file",
            "hint": "Ensure blocks use ```yaml:{block_name} format",
        }

    explicit_session = session_id is not None

    # H02: Validate working root before writing extracted artifacts
    _safe_working_root(project_root)

    # Determine session ID if not provided
    if not session_id:
        current_session_dir = get_current_session_dir(project_root)
        if current_session_dir:
            session_id = current_session_dir.name

    # Store extracted data in session-specific or legacy location
    dirs = ensure_directories(project_root, session_id)
    phase_file = dirs["phase_data"] / f"phase{phase}.yaml"

    # H06: Snapshot any pre-existing canonical YAML digest so extract_from_markdown and load_phase_data agree deterministically
    canonical_name = PHASE_FILE_NAMES.get(phase, f"phase{phase}.yaml")
    canonical_candidate = dirs["phase_data"] / canonical_name
    if not canonical_candidate.exists() and phase == 2:
        agg_cand = dirs["phase_data"] / "P2_final_aggregated.yaml"
        if agg_cand.exists():
            canonical_candidate = agg_cand
    canonical_sha256_at_extract = None
    if canonical_candidate.exists() and not canonical_candidate.is_symlink():
        canonical_sha256_at_extract = hashlib.sha256(_safe_read_bytes(canonical_candidate)).hexdigest()
    _LAST_EXTRACTED_CANONICAL_DIGEST[(str(dirs["phase_data"].resolve()), phase)] = canonical_sha256_at_extract

    phase_data = {
        "schema_version": SCHEMA_VERSION,
        "phase": phase,
        "extracted_at": datetime.now().isoformat(),
        "source_file": str(md_path),
        "source_sha256": hashlib.sha256(raw_md_bytes).hexdigest(),
        "blocks": extraction["blocks"],
    }

    if session_id:
        phase_data["session_id"] = session_id

    with _file_lock(phase_file):
        _atomic_dump_yaml(phase_file, phase_data)

    # Update session extraction status
    session = load_session(project_root, session_id)
    if explicit_session and not session:
        return {"status": "error", "phase": phase, "error": f"Session not found: {session_id}"}

    if session:
        entity_count = _count_entities(extraction["blocks"])

        # Handle both old and new extraction_status formats
        if "extraction_status" not in session:
            session["extraction_status"] = {}

        prev_p_ext = session["extraction_status"].get(f"phase{phase}")
        prev_accepted = prev_p_ext.get("accepted_payload_sha256") if isinstance(prev_p_ext, dict) else None
        prev_end_done = prev_p_ext.get("phase_end_completed") if isinstance(prev_p_ext, dict) else None
        new_p_ext = {
            "extracted": True,
            "entities": entity_count,
            "blocks": extraction["block_names"],
            "active_source": "extracted",
            "canonical_sha256_at_extract": canonical_sha256_at_extract,
        }
        if prev_accepted is not None:
            new_p_ext["accepted_payload_sha256"] = prev_accepted
        if prev_end_done is not None:
            new_p_ext["phase_end_completed"] = prev_end_done
        session["extraction_status"][f"phase{phase}"] = new_p_ext

        # Persist source selection BEFORE validate_phase so normal load_phase_data matches --extract deterministically
        src_upd = update_session(project_root, {"extraction_status": session["extraction_status"]}, session_id)
        if src_upd.get("status") != "success":
            return {"status": "error", "phase": phase, "error": src_upd.get("error", "Session update failed")}

        # Mark phase complete in session state (M9 fix: gated by mark_complete param)
        # When called from phase_end_protocol, mark_complete=False — completion
        # is deferred until after validation passes.
        if mark_complete:
            required_phases = sorted(set(range(1, phase)) | set(PHASE_DEPENDENCIES.get(phase, {}).get("requires", [])))
            completed_set = set(session.get("phases_completed", []))
            missing_prereqs = [p for p in required_phases if p not in completed_set]

            validation_result = validate_phase(phase, project_root, session_id=session_id)

            if missing_prereqs:
                return {
                    "status": "error",
                    "phase": phase,
                    "error": f"Prerequisite phase(s) not completed: {missing_prereqs}",
                    "stored_to": str(phase_file),
                    "session_id": session_id,
                }

            if validation_result.get("status") == "passed":
                if "phases_completed" not in session:
                    session["phases_completed"] = []

                if phase not in session["phases_completed"]:
                    session["phases_completed"].append(phase)
                    session["phases_completed"].sort()

                # Do NOT overwrite accepted_payload_sha256 here so --phase-end detects replay changes;
                # only phase_end_protocol establishes accepted_payload_sha256.
                new_extract_sha = _compute_canonical_payload_sha256(phase_data)
                downstream_completed = [p for p in session.get("phases_completed", []) if int(p) > phase]
                changed_vs_accepted = bool(
                    downstream_completed and (prev_accepted is None or new_extract_sha != prev_accepted)
                )
                if changed_vs_accepted:
                    session["phases_completed"] = [p for p in session["phases_completed"] if int(p) <= phase]
                    for q in range(phase + 1, 9):
                        q_ext = session["extraction_status"].get(f"phase{q}")
                        if isinstance(q_ext, dict):
                            session["extraction_status"][f"phase{q}"] = dict(q_ext, phase_end_completed=False)
                    session["current_phase"] = phase + 1 if phase < 8 else 8
                    if session.get("status") in ("completed", "p8_completed_p8r_pending"):
                        session["status"] = "in_progress"
                        session["ended_at"] = None
                else:
                    session["current_phase"] = max(session.get("current_phase", 1), phase + 1 if phase < 8 else 8)
                upd = update_session(project_root, session, session_id)
                if upd.get("status") != "success":
                    return {"status": "error", "phase": phase, "error": upd.get("error", "Session update failed")}
                if changed_vs_accepted and phase < 8:
                    _reopen_session_queue_if_managed(
                        project_root, session_id, phase + 1, include_p8r=True, command="--reopen"
                    )
            else:
                # H04: Cascade revocation to phase and all downstream completed phases
                session["phases_completed"] = [p for p in session.get("phases_completed", []) if p < phase]
                existing_cur = int(session.get("current_phase", phase) or phase)
                session["current_phase"] = min(existing_cur, phase)
                if session.get("status") in ("completed", "p8_completed_p8r_pending"):
                    session["status"] = "in_progress"
                upd = update_session(project_root, session, session_id)
                if upd.get("status") != "success":
                    return {"status": "error", "phase": phase, "error": upd.get("error", "Session update failed")}
                return {
                    "status": validation_result.get("status", "blocking"),
                    "phase": phase,
                    "blocks_extracted": extraction["count"],
                    "validation": validation_result,
                    "stored_to": str(phase_file),
                    "session_id": session_id,
                }

    return {
        "status": "success",
        "phase": phase,
        "blocks_extracted": extraction["count"],
        "blocks": {
            name: {"count": _count_items(data)}
            for name, data in extraction["blocks"].items()
        },
        "stored_to": str(phase_file),
        "session_id": session_id,
    }


def _count_entities(blocks: Dict) -> int:
    """Count total entities across all blocks."""
    total = 0
    for data in blocks.values():
        total += _count_items(data)
    return total


def _count_items(data: Any) -> int:
    """Count items in a data structure."""
    if isinstance(data, list):
        return len(data)
    elif isinstance(data, dict):
        # Count items in common list-like keys
        for key in ["modules", "entries", "flows", "threats", "risks", "items"]:
            if key in data and isinstance(data[key], list):
                return len(data[key])
        # Default: count top-level keys
        return len(data)
    return 1


# ============================================================================
# JSON Storage (Option B - Backup Approach)
# ============================================================================

def store_json(
    json_file: str,
    phase: int,
    project_root: str,
    block_name: Optional[str] = None,
    session_id: Optional[str] = None
) -> Dict:
    """
    Store JSON input directly (Option B backup mode).

    Args:
        json_file: Path to JSON file
        phase: Phase number
        project_root: Project root directory
        block_name: Optional block name (defaults to "data")
        session_id: Optional session ID (uses current session if not specified)

    Returns:
        Storage result
    """
    json_path = Path(json_file)

    if not json_path.exists():
        return {"error": f"File not found: {json_path}"}

    with open(json_path, "r", encoding="utf-8") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError as e:
            return {"error": f"Invalid JSON: {e}"}

    # Determine block name
    if block_name is None:
        block_name = "data"

    # Determine session ID if not provided
    if not session_id:
        current_session_dir = get_current_session_dir(project_root)
        if current_session_dir:
            session_id = current_session_dir.name

    # Store as phase data
    dirs = ensure_directories(project_root, session_id)
    phase_file = dirs["phase_data"] / f"phase{phase}.yaml"

    with _file_lock(phase_file):
        # Load existing or create new (bounded & symlink-safe)
        if phase_file.exists():
            phase_data = _safe_load_yaml_unique(phase_file) or {}
        else:
            phase_data = {
                "phase": phase,
                "extracted_at": datetime.now().isoformat(),
                "source_file": str(json_path),
                "blocks": {},
            }

        if not isinstance(phase_data.get("blocks"), dict):
            phase_data["blocks"] = {}
        phase_data["blocks"][block_name] = data
        phase_data["last_updated"] = datetime.now().isoformat()
        if session_id:
            phase_data["session_id"] = session_id

        _atomic_dump_yaml(phase_file, phase_data)

    return {
        "status": "success",
        "phase": phase,
        "block_name": block_name,
        "items_stored": _count_items(data),
        "stored_to": str(phase_file),
        "mode": "json_direct (Option B)",
        "session_id": session_id,
    }


# ============================================================================
# Query Functions
# ============================================================================

# Canonical per-phase Dual-Output YAML file names
PHASE_FILE_NAMES = {
    1: "P1_project_context.yaml",
    2: "P2_dfd_elements.yaml",
    3: "P3_boundary_context.yaml",
    4: "P4_security_gaps.yaml",
    5: "P5_threat_inventory.yaml",
    6: "P6_validated_risks.yaml",
    7: "P7_mitigation_plan.yaml",
    8: "P8_report_manifest.yaml",
}

def _resolve_phase_data_path(
    phase: int,
    project_root: str,
    session_id: Optional[str] = None,
) -> Tuple[Optional[Path], Optional[str]]:
    """Resolve the active YAML path for a phase and its source kind ('canonical', 'extracted', or 'legacy')."""
    data_dir = get_phase_data_dir(project_root, session_id)

    phase_filename = PHASE_FILE_NAMES.get(phase, f"phase{phase}.yaml")
    canonical_file = data_dir / phase_filename
    if not canonical_file.exists() and phase == 2:
        agg_file = data_dir / "P2_final_aggregated.yaml"
        if agg_file.exists():
            canonical_file = agg_file
    extracted_file = data_dir / f"phase{phase}.yaml"

    sess = load_session(project_root, session_id)
    ext_meta = (sess or {}).get("extraction_status", {}).get(f"phase{phase}", {})

    # H04/H06: Committed Option-C invalidation governs resolution even if cleanup of stale extracted YAML was interrupted
    if isinstance(ext_meta, dict) and ext_meta.get("active_source") == "invalidated":
        if canonical_file.exists():
            if canonical_file.is_symlink():
                return None, None
            try:
                curr_can_digest = hashlib.sha256(_safe_read_bytes(canonical_file)).hexdigest()
            except (OSError, ValueError):
                return None, None
            if curr_can_digest != ext_meta.get("retired_canonical_sha256"):
                return canonical_file, "canonical"
        return None, None

    if canonical_file.exists() and extracted_file.exists():
        if canonical_file.is_symlink() or extracted_file.is_symlink():
            print("Warning: Symlink phase file rejected during precedence check", file=sys.stderr)
            return None, None
        # H06: Deterministic source selection using persisted extraction state / canonical digest rather than timestamps alone
        recorded_digest = "__UNSET__"
        if isinstance(ext_meta, dict) and ext_meta.get("active_source") == "extracted":
            recorded_digest = ext_meta.get("canonical_sha256_at_extract")
        elif isinstance(ext_meta, dict) and ext_meta.get("active_source") == "canonical":
            recorded_digest = "__CANONICAL__"
        else:
            mem_key = (str(data_dir.resolve()), phase)
            if mem_key in _LAST_EXTRACTED_CANONICAL_DIGEST:
                recorded_digest = _LAST_EXTRACTED_CANONICAL_DIGEST[mem_key]

        try:
            curr_can_digest = hashlib.sha256(_safe_read_bytes(canonical_file)).hexdigest()
        except (OSError, ValueError):
            return None, None
        if recorded_digest == "__CANONICAL__":
            return canonical_file, "canonical"
        if recorded_digest != "__UNSET__":
            if curr_can_digest == recorded_digest:
                return extracted_file, "extracted"
            return canonical_file, "canonical"
        if extracted_file.stat().st_mtime_ns > canonical_file.stat().st_mtime_ns:
            return extracted_file, "extracted"
        return canonical_file, "canonical"
    if canonical_file.exists():
        if canonical_file.is_symlink():
            return None, None
        return canonical_file, "canonical"
    if extracted_file.exists():
        return extracted_file, "extracted"
    if not session_id:
        legacy_file = get_phase_working_dir(project_root) / "phase_data" / f"phase{phase}.yaml"
        if legacy_file.exists():
            return legacy_file, "legacy"
    return None, None


def load_phase_data(
    phase: int,
    project_root: str,
    session_id: Optional[str] = None
) -> Optional[Dict]:
    """
    Load phase data from storage.

    Args:
        phase: Phase number (1-8)
        project_root: Project root directory
        session_id: Optional specific session ID (uses current session if not specified)

    Returns:
        Phase data dict, or None if not found
    """
    # Get appropriate data directory
    override = _VALIDATION_DATA_OVERRIDE.get((str(Path(project_root).resolve()), session_id, phase))
    if override is not None:
        return override

    phase_file, _source_kind = _resolve_phase_data_path(phase, project_root, session_id=session_id)
    if phase_file is None:
        return None

    if phase_file.is_symlink():
        print(f"Warning: Symlink phase file rejected: {phase_file}", file=sys.stderr)
        return None

    # F9: Cache lookup keyed by resolved path + SHA-256 content digest (immune to equal-size mtime-preserving edits)
    try:
        raw_bytes = _safe_read_bytes(phase_file, max_bytes=MAX_YAML_BYTES)
        resolved = str(phase_file.resolve())
        digest = hashlib.sha256(raw_bytes).hexdigest()
        cache_key = f"{resolved}:{digest}"
        if cache_key in _PHASE_DATA_CACHE:
            return _PHASE_DATA_CACHE[cache_key]
        raw_text = raw_bytes.decode("utf-8")
        data = _safe_load_yaml_unique(raw_text)
        _evict_phase_cache(phase_file)
        _PHASE_DATA_CACHE[cache_key] = data
        return data
    except (ValueError, UnicodeDecodeError, yaml.YAMLError, IOError, OSError) as e:
        print(f"Warning: {e}", file=sys.stderr)
        return None


def query_phase(
    phase: int,
    project_root: str,
    query_type: Optional[str] = None,
    element_id: Optional[str] = None,
    block_name: Optional[str] = None,
    summary: bool = False,
    session_id: Optional[str] = None
) -> Dict:
    """
    Query phase data.

    Args:
        phase: Phase number
        project_root: Project root directory
        query_type: Type of data to query (e.g., "entry_points", "threats")
        element_id: Specific element to query
        block_name: Specific block to query
        summary: Return summary instead of full data
        session_id: Optional session ID

    Returns:
        Query result
    """
    phase_data = load_phase_data(phase, project_root, session_id=session_id)

    if not phase_data:
        return {
            "error": f"No data found for phase {phase}",
            "hint": f"Run --extract on P{phase}-*.md first",
        }

    blocks = _unwrap_blocks(phase_data)

    # Summary mode: return overview
    if summary:
        return {
            "phase": phase,
            "extracted_at": phase_data.get("extracted_at"),
            "source_file": phase_data.get("source_file"),
            "blocks": {
                name: {
                    "count": _count_items(data),
                    "type": type(data).__name__,
                }
                for name, data in blocks.items()
            },
        }

    # Query specific block
    if block_name:
        if block_name not in blocks:
            return {
                "error": f"Block '{block_name}' not found in phase {phase}",
                "available_blocks": list(blocks.keys()),
            }
        return {
            "phase": phase,
            "block": block_name,
            "data": blocks[block_name],
        }

    # Query by type mapping
    type_block_mapping = {
        "entry_points": "entry_point_inventory",
        "modules": "module_inventory",
        "checklist": "discovery_checklist",
        "dfd": "dfd_elements",
        "flows": "data_flows",
        "gaps": "security_gaps",
        "threats": "threat_inventory",
        "risks": "validated_risks",
        "attacks": "attack_paths",
        "mitigations": "mitigation_plan",
    }

    if query_type:
        target_block = type_block_mapping.get(query_type, query_type)
        if target_block in blocks:
            return {
                "phase": phase,
                "query_type": query_type,
                "block": target_block,
                "data": blocks[target_block],
            }
        return {
            "error": f"Query type '{query_type}' not found",
            "available_blocks": list(blocks.keys()),
        }

    # Query specific element across blocks
    if element_id:
        results = _find_element(blocks, element_id)
        if results:
            return {
                "phase": phase,
                "element_id": element_id,
                "found_in": results,
            }
        return {
            "error": f"Element '{element_id}' not found in phase {phase}",
        }

    # Default: return all blocks
    return {
        "phase": phase,
        "blocks": blocks,
    }


def _find_element(blocks: Dict, element_id: str) -> List[Dict]:
    """Find element by ID across all blocks."""
    results = []

    for block_name, data in blocks.items():
        found = _search_in_data(data, element_id)
        if found:
            results.append({
                "block": block_name,
                "data": found,
            })

    return results


def _search_in_data(data: Any, element_id: str, path: str = "") -> Optional[Any]:
    """Recursively search for element by ID."""
    if isinstance(data, dict):
        # Check if this dict has matching id
        if data.get("id") == element_id:
            return data
        # Search in values
        for key, value in data.items():
            result = _search_in_data(value, element_id, f"{path}.{key}")
            if result:
                return result
    elif isinstance(data, list):
        for i, item in enumerate(data):
            result = _search_in_data(item, element_id, f"{path}[{i}]")
            if result:
                return result
    return None


def _extract_threat_element_id(threat_id: str) -> str:
    """Reconstruct element ID from T-{STRIDE}-{ELEMENT_ID}-{SEQ} threat IDs."""
    if not isinstance(threat_id, str) or not threat_id.startswith("T-"):
        return ""
    parts = threat_id.split("-")
    if len(parts) >= 5:
        return "-".join(parts[2:-1])
    if len(parts) == 4:
        return parts[2]
    return ""


def _element_matches(candidate: str, element_id: str) -> bool:
    """Exact element ID comparison tolerating hyphenated vs compact forms (e.g. P-001 vs P001)."""
    if not candidate or not element_id:
        return False
    return candidate == element_id or candidate.replace("-", "") == element_id.replace("-", "")


def query_threats_for_element(
    element_id: str,
    project_root: str,
    session_id: Optional[str] = None
) -> Dict:
    """Query all threats associated with a specific element."""
    # Load phase 5 (threats) and phase 6 (validated risks)
    p5_data = load_phase_data(5, project_root, session_id=session_id)
    p6_data = load_phase_data(6, project_root, session_id=session_id)

    results = {
        "element_id": element_id,
        "threats": [],
        "validated_risks": [],
    }

    if p5_data:
        threats = _unwrap_blocks(p5_data).get("threat_inventory", {})
        if isinstance(threats, dict) and "threats" in threats:
            threat_list = threats["threats"]
        elif isinstance(threats, list):
            threat_list = threats
        else:
            threat_list = []

        for threat in threat_list:
            if isinstance(threat, dict):
                tid = threat.get("id", "") or threat.get("threat_id", "")
                tid_elem = _extract_threat_element_id(tid)
                elem_refs = threat.get("element_refs") or []
                affected = threat.get("affected_elements") or []
                if (
                    _element_matches(threat.get("element_id", ""), element_id)
                    or _element_matches(threat.get("target_element", ""), element_id)
                    or _element_matches(threat.get("target", ""), element_id)
                    or _element_matches(tid_elem, element_id)
                    or any(_element_matches(str(r), element_id) for r in elem_refs)
                    or any(_element_matches(str(r), element_id) for r in affected)
                ):
                    results["threats"].append(threat)

    if p6_data:
        risks = _unwrap_blocks(p6_data).get("validated_risks", {})
        if isinstance(risks, dict) and ("risk_details" in risks or "risks" in risks):
            risk_list = risks.get("risk_details") or risks.get("risks") or []
        elif isinstance(risks, list):
            risk_list = risks
        else:
            risk_list = []

        for risk in risk_list:
            if isinstance(risk, dict):
                threat_refs = risk.get("threat_refs") or risk.get("threat_ref") or []
                if isinstance(threat_refs, str):
                    threat_refs = [threat_refs]
                elem_refs = risk.get("element_refs") or []
                affected = risk.get("affected_elements") or []
                if (
                    _element_matches(risk.get("element_id", ""), element_id)
                    or _element_matches(_extract_threat_element_id(risk.get("threat_id", "")), element_id)
                    or any(_element_matches(_extract_threat_element_id(str(ref)), element_id) for ref in threat_refs)
                    or any(_element_matches(str(r), element_id) for r in elem_refs)
                    or any(_element_matches(str(r), element_id) for r in affected)
                ):
                    results["validated_risks"].append(risk)

    results["threat_count"] = len(results["threats"])
    results["risk_count"] = len(results["validated_risks"])

    return results


# ============================================================================
# Validation Functions
# ============================================================================

def validate_p1_checklist(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 1 discovery checklist completeness.

    Validation Gates (from design doc):
    - BLOCKING: All checklist items have status in [COMPLETED, NOT_APPLICABLE]
    - BLOCKING: No items with scanned: false
    - BLOCKING: schema_version must match SCHEMA_VERSION (P1-GAP-12)
    - WARNING: Sum of counts matches entry_point_inventory length
    """
    phase_data = load_phase_data(1, project_root, session_id=session_id)

    if not phase_data:
        return {
            "status": "error",
            "phase": 1,
            "message": "Phase 1 data not found. Run --extract first.",
        }

    # P1-GAP-12: Validate schema_version
    # Tolerates both bare "3.3.0" and date-suffixed "3.3.0 (20261130b)" formats
    schema_version = phase_data.get("schema_version", "")
    if not schema_version.startswith(SCHEMA_VERSION):
        return {
            "status": "blocking",
            "phase": 1,
            "gate": "schema_version",
            "message": f"Invalid schema_version: '{schema_version}'. Expected prefix: '{SCHEMA_VERSION}'",
            "action_required": "FIX",
            "hint": f"Ensure P1_project_context.yaml has 'schema_version: \"{SCHEMA_VERSION}\"' or \"{SCHEMA_VERSION} (YYYYMMDD{chr(97)})\" at the top",
        }

    blocks = phase_data.get("blocks", phase_data)
    checklist = blocks.get("discovery_checklist", {})
    entry_points = blocks.get("entry_point_inventory", {})

    # P1-GAP-NEW-09: Validate project_context block (BLOCKING per spec line 41)
    project_context = blocks.get("project_context", phase_data.get("project_context", {}))
    if not project_context:
        return {
            "status": "blocking",
            "phase": 1,
            "gate": "project_context",
            "message": "Missing project_context block",
            "action_required": "FIX",
            "hint": "P1 output must include project_context with project_type and tech_stack",
        }

    # Validate required fields in project_context
    project_type = project_context.get("project_type", "")
    tech_stack = project_context.get("tech_stack", {})
    if not project_type:
        return {
            "status": "blocking",
            "phase": 1,
            "gate": "project_context.project_type",
            "message": "Missing project_type in project_context",
            "action_required": "FIX",
            "hint": "project_context must include project_type (e.g., 'web_application', 'api_service', 'microservices')",
        }

    if not checklist:
        return {
            "status": "blocking",
            "phase": 1,
            "gate": "discovery_checklist",
            "message": "Missing discovery_checklist block",
            "action_required": "FIX",
        }

    # Get checklist items
    checklist_items = checklist.get("checklist", checklist)
    if not isinstance(checklist_items, dict):
        return {
            "status": "blocking",
            "phase": 1,
            "gate": "checklist_format",
            "message": "Invalid checklist format",
        }

    blocking_issues = []
    warnings = []

    if not tech_stack:
        blocking_issues.append({
            "type": "missing_tech_stack",
            "issue": "Missing or empty project_context.tech_stack",
            "severity": "BLOCKING",
        })

    if "module_inventory" not in blocks or not isinstance(blocks.get("module_inventory"), dict):
        blocking_issues.append({
            "type": "missing_module_inventory",
            "issue": "Missing module_inventory block",
            "severity": "BLOCKING",
        })

    if "entry_point_inventory" not in blocks or not isinstance(blocks.get("entry_point_inventory"), dict):
        blocking_issues.append({
            "type": "missing_entry_point_inventory",
            "issue": "Missing entry_point_inventory block",
            "severity": "BLOCKING",
        })

    # Check each entry point type
    for ep_type in ENTRY_POINT_TYPES:
        item = checklist_items.get(ep_type, {})

        # BLOCKING: scanned must be true
        if not item.get("scanned", False):
            blocking_issues.append({
                "type": ep_type,
                "issue": "Not scanned",
                "severity": "BLOCKING",
            })

        # BLOCKING: status must be COMPLETED or NOT_APPLICABLE
        status = item.get("status", "UNKNOWN")
        if status not in ["COMPLETED", "NOT_APPLICABLE"]:
            blocking_issues.append({
                "type": ep_type,
                "issue": f"Invalid status: {status}",
                "severity": "BLOCKING",
            })

    # WARNING: Count consistency check
    summary = checklist.get("summary", {})
    total_from_checklist = summary.get("total_entry_points", 0)

    # Count from entry_point_inventory
    total_from_inventory = 0
    if isinstance(entry_points, dict):
        for key in ["api_entries", "ui_entries", "system_entries", "hidden_entries"]:
            items = entry_points.get(key, [])
            if isinstance(items, list):
                total_from_inventory += len(items)

    if total_from_checklist != total_from_inventory and total_from_inventory > 0:
        warnings.append({
            "issue": "Entry point count mismatch",
            "checklist_count": total_from_checklist,
            "inventory_count": total_from_inventory,
            "severity": "WARNING",
        })

    # P1-GAP-04: Validate Entry Point ID format (EP-{TYPE}-{NNN})
    ep_id_pattern = re.compile(r'^EP-(API|UI|SYS|HID|WS|GQL|MQ|CRON|FILE|DBG|INT)-\d{3}$')
    seen_ep_ids = set()
    ep_id_issues = []

    if isinstance(entry_points, dict):
        for key in ["api_entries", "ui_entries", "system_entries", "hidden_entries"]:
            items = entry_points.get(key, [])
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        ep_id = item.get("id", "")
                        # Check format
                        if ep_id and not ep_id_pattern.match(ep_id):
                            ep_id_issues.append({
                                "id": ep_id,
                                "issue": "Invalid format",
                                "expected": "EP-{TYPE}-{NNN} where TYPE is API|UI|SYS|HID|WS|GQL|MQ|CRON|FILE|DBG|INT",
                            })
                        # Check uniqueness
                        if ep_id in seen_ep_ids:
                            blocking_issues.append({
                                "id": ep_id,
                                "issue": "Duplicate Entry Point ID",
                                "severity": "BLOCKING",
                            })
                        else:
                            seen_ep_ids.add(ep_id)

    if ep_id_issues:
        warnings.append({
            "issue": "Entry Point ID format warnings",
            "count": len(ep_id_issues),
            "details": ep_id_issues[:10],  # Limit to first 10
            "severity": "WARNING",
        })

    # P1-GAP-NEW-05: Validate coverage_confidence block
    coverage_confidence = blocks.get("coverage_confidence", phase_data.get("coverage_confidence", {}))
    if not coverage_confidence:
        warnings.append({
            "type": "missing_coverage_confidence",
            "issue": "Missing coverage_confidence block",
            "hint": "P1 output should include coverage_confidence with overall_confidence",
            "severity": "WARNING",
        })
    else:
        overall_conf = coverage_confidence.get("overall_confidence", -1)
        if not isinstance(overall_conf, (int, float)) or overall_conf < 0 or overall_conf > 1:
            warnings.append({
                "type": "invalid_coverage_confidence",
                "issue": f"Invalid overall_confidence value: {overall_conf}",
                "expected": "Float between 0.0 and 1.0",
                "severity": "WARNING",
            })
        elif overall_conf < 0.70:
            warnings.append({
                "type": "low_coverage_confidence",
                "issue": f"Low coverage confidence: {overall_conf:.2f}",
                "recommendation": "Review uncertainty sources before proceeding",
                "severity": "WARNING",
            })

    # P1-GAP-NEW-06: Validate module_inventory security_level
    module_inventory = blocks.get("module_inventory", {})
    modules_list = module_inventory.get("modules", []) if isinstance(module_inventory, dict) else []
    modules_without_security_level = []

    for module in modules_list:
        if isinstance(module, dict):
            mid = module.get("id", module.get("name", "unknown"))
            security_level = module.get("security_level", "")
            if not security_level:
                modules_without_security_level.append(mid)
            elif security_level not in ["HIGH", "MEDIUM", "LOW", "CRITICAL"]:
                warnings.append({
                    "type": "invalid_security_level",
                    "module_id": mid,
                    "issue": f"Invalid security_level: {security_level}",
                    "expected": ["HIGH", "MEDIUM", "LOW", "CRITICAL"],
                    "severity": "WARNING",
                })

    if modules_without_security_level:
        warnings.append({
            "type": "missing_security_level",
            "issue": f"{len(modules_without_security_level)} modules missing security_level",
            "modules": modules_without_security_level[:10],  # Limit to first 10
            "hint": "Each module should have security_level: HIGH|MEDIUM|LOW|CRITICAL",
            "severity": "WARNING",
        })

    # Determine overall status
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 1,
            "validation": "checklist",
            "passed": False,
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 1 validation FAILED - blocking issues found",
            "options": [
                "[1] FIX - Supplement missing entry discovery",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    return {
        "status": "passed",
        "phase": 1,
        "validation": "checklist",
        "passed": True,
        "coverage": summary.get("coverage", "N/A"),
        "total_entry_points": total_from_checklist,
        "warnings": warnings,
        "message": "Phase 1 validation PASSED",
    }


def validate_p2_l1_coverage(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 2 L1 interface 100% coverage.

    Validation Gates (from design doc):
    - BLOCKING: l1_coverage.coverage_percentage == 100
    - BLOCKING: All entry_point_analysis.*.analyzed == true
    - WARNING: All entry_point_analysis.*.data_flow_traced == true
    """
    phase_data = load_phase_data(2, project_root, session_id=session_id)

    if not phase_data:
        return {
            "status": "error",
            "phase": 2,
            "message": "Phase 2 data not found. Run --extract first.",
        }

    blocks = _unwrap_blocks(phase_data)
    data_flows = blocks.get("data_flows", {})
    dfd_elements = blocks.get("dfd_elements", {})

    # Get L1 coverage info (support data_flows.l1_coverage, dfd_elements.l1_coverage, or top-level l1_coverage)
    l1_coverage = {}
    if isinstance(data_flows, dict) and data_flows.get("l1_coverage"):
        l1_coverage = data_flows.get("l1_coverage") or {}
    elif isinstance(dfd_elements, dict) and dfd_elements.get("l1_coverage"):
        l1_coverage = dfd_elements.get("l1_coverage") or {}
    elif isinstance(blocks.get("l1_coverage"), dict):
        l1_coverage = blocks.get("l1_coverage") or {}

    if not l1_coverage or not isinstance(l1_coverage, dict):
        return {
            "status": "blocking",
            "phase": 2,
            "validation": "l1_coverage",
            "passed": False,
            "message": "No l1_coverage block found in data_flows or dfd_elements",
            "hint": "Ensure P2 output includes l1_coverage in dfd_elements or data_flows block",
            "action_required": "FIX",
        }

    blocking_issues = []
    warnings = []

    # Support legacy coverage_percentage schema AND shipped P2 multi-dimensional schemas
    dim_thresholds = {
        "interfaces": 100.0,
        "entry_points": 100.0,
        "modules": 100.0,
        "data_flows": 100.0,
        "call_chains": 95.0,
        "data_stores": 100.0,
    }
    present_dims = [k for k in dim_thresholds if k in l1_coverage and l1_coverage.get(k) is not None]

    if present_dims:
        if not ("interfaces" in present_dims or "entry_points" in present_dims):
            blocking_issues.append({"issue": "l1_coverage missing required dimension 'interfaces'/'entry_points'", "severity": "BLOCKING"})
        if "data_flows" not in present_dims:
            blocking_issues.append({"issue": "l1_coverage missing required dimension 'data_flows'", "severity": "BLOCKING"})
        if not ("call_chains" in present_dims or "modules" in present_dims):
            blocking_issues.append({"issue": "l1_coverage missing required dimension 'call_chains'/'modules'", "severity": "BLOCKING"})
        if "data_stores" not in present_dims:
            blocking_issues.append({"issue": "l1_coverage missing required dimension 'data_stores'", "severity": "BLOCKING"})
        dim_ratios = []
        for dim_name in present_dims:
            val = l1_coverage[dim_name]
            req = dim_thresholds[dim_name]
            if isinstance(val, dict):
                dim_status = str(val.get("status", "")).upper()
                dim_cov = val.get("coverage")
                dim_pct = val.get("coverage_percentage")
                if isinstance(dim_pct, (int, float)):
                    pct = float(dim_pct)
                elif isinstance(dim_cov, (int, float)):
                    pct = float(dim_cov) * 100.0 if dim_cov <= 1.0 else float(dim_cov)
                elif dim_status in ("PASS", "COMPLETE", "100%"):
                    pct = 100.0
                else:
                    pct = 0.0
                if dim_status and dim_status not in ("PASS", "COMPLETE", "100%"):
                    blocking_issues.append({
                        "issue": f"L1 dimension '{dim_name}' status is {dim_status}",
                        "dimension": dim_name,
                        "severity": "BLOCKING",
                    })
                untraced_flows = val.get("untraced_flows")
                if isinstance(untraced_flows, list) and untraced_flows:
                    blocking_issues.append({
                        "issue": f"L1 dimension '{dim_name}' has untraced flows: {untraced_flows[:5]}",
                        "dimension": dim_name,
                        "severity": "BLOCKING",
                    })
            elif isinstance(val, (int, float)):
                pct = float(val) * 100.0 if 0 < float(val) <= 1.0 else float(val)
            else:
                pct = 0.0
            dim_ratios.append(pct)
            if pct < req:
                blocking_issues.append({
                    "issue": f"L1 dimension '{dim_name}' coverage {pct}% below required {req}%",
                    "dimension": dim_name,
                    "current": pct,
                    "required": req,
                    "severity": "BLOCKING",
                })

        overall_str = str(l1_coverage.get("overall_status", "")).upper()
        if overall_str and overall_str not in ("PASS", "COMPLETE", "100%"):
            blocking_issues.append({
                "issue": f"L1 overall_status is {overall_str}",
                "severity": "BLOCKING",
            })
        overall_block = l1_coverage.get("overall")
        if isinstance(overall_block, dict):
            verif = overall_block.get("dimensions_verified")
            passed_cnt = overall_block.get("dimensions_passed")
            if isinstance(verif, int) and isinstance(passed_cnt, int) and passed_cnt < verif:
                blocking_issues.append({
                    "issue": f"L1 overall passed only {passed_cnt}/{verif} dimensions",
                    "severity": "BLOCKING",
                })
            rec = str(overall_block.get("recommendation", "")).upper()
            if rec and rec not in ("PROCEED_TO_PHASE_3", "PASS", "PROCEED"):
                blocking_issues.append({
                    "issue": f"L1 overall recommendation is {rec}",
                    "severity": "BLOCKING",
                })
        coverage_pct = round(min(dim_ratios) if dim_ratios else 0.0, 2)
    elif "coverage_percentage" in l1_coverage:
        coverage_pct = l1_coverage.get("coverage_percentage", 0)
        if not isinstance(coverage_pct, (int, float)) or coverage_pct < 100:
            blocking_issues.append({
                "issue": "L1 coverage below 100%",
                "current": coverage_pct,
                "required": 100,
                "severity": "BLOCKING",
            })
    else:
        coverage_pct = 0
        blocking_issues.append({
            "issue": "l1_coverage missing coverage_percentage and dimension metrics",
            "severity": "BLOCKING",
        })

    # Check individual entry point / interface analysis
    ep_analysis = l1_coverage.get("entry_point_analysis") or l1_coverage.get("interface_analysis") or {}
    unanalyzed = []
    untraced = []

    if isinstance(ep_analysis, dict):
        for ep_id, status in ep_analysis.items():
            if isinstance(status, dict):
                if not status.get("analyzed", False):
                    unanalyzed.append(ep_id)
                if not status.get("data_flow_traced", False):
                    untraced.append(ep_id)

    # BLOCKING: All must be analyzed
    if unanalyzed:
        blocking_issues.append({
            "issue": "Entry points not analyzed",
            "count": len(unanalyzed),
            "entry_points": unanalyzed[:10],  # Show first 10
            "severity": "BLOCKING",
        })

    # WARNING: Data flow tracing
    if untraced:
        warnings.append({
            "issue": "Entry points without data flow tracing",
            "count": len(untraced),
            "entry_points": untraced[:10],
            "severity": "WARNING",
        })

    # Determine overall status
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 2,
            "validation": "l1_coverage",
            "passed": False,
            "coverage_percentage": coverage_pct,
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 2 validation FAILED - L1 coverage incomplete",
            "options": [
                "[1] FIX - Analyze missing entry points",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    return {
        "status": "passed",
        "phase": 2,
        "validation": "l1_coverage",
        "passed": True,
        "coverage_percentage": coverage_pct,
        "total_analyzed": l1_coverage.get("analyzed", l1_coverage.get("total_entry_points", 0)),
        "warnings": warnings,
        "message": "Phase 2 validation PASSED - 100% L1 coverage achieved",
    }


def validate_p3_trust_boundaries(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 3 trust boundary completeness.

    Validation Gates (from P3-TRUST-BOUNDARY.md):
    - BLOCKING: trust_boundaries block present with at least 1 boundary
    - BLOCKING: All boundaries have valid TB-xxx IDs
    - BLOCKING: Each boundary has type from [Network, Process, User, Data, Service, Model, Agent]
    - WARNING: cross_boundary_flows should reference defined boundaries
    - WARNING: interfaces should have valid IF-xxx IDs
    """
    phase_data = load_phase_data(3, project_root, session_id=session_id)

    if not phase_data:
        return {
            "status": "error",
            "phase": 3,
            "message": "Phase 3 data not found. Run --extract first.",
        }

    blocks = _unwrap_blocks(phase_data)
    boundary_context = blocks.get("boundary_context", {})
    if not isinstance(boundary_context, dict):
        boundary_context = {}
    boundaries = blocks.get("trust_boundaries") or boundary_context.get("trust_boundaries") or boundary_context.get("boundaries", {})
    interfaces = blocks.get("interfaces") or boundary_context.get("interfaces", {})
    data_nodes = blocks.get("data_nodes") or boundary_context.get("data_nodes", {})
    cross_flows = blocks.get("cross_boundary_flows") or boundary_context.get("cross_boundary_flows", {})

    if not boundaries:
        return {
            "status": "blocking",
            "phase": 3,
            "gate": "trust_boundaries",
            "message": "Missing trust_boundaries block",
            "action_required": "FIX",
        }

    blocking_issues = []
    warnings = []

    # Extract boundary list (handle both list and dict formats)
    boundary_list = boundaries if isinstance(boundaries, list) else boundaries.get("boundaries", [])
    if not boundary_list:
        return {
            "status": "blocking",
            "phase": 3,
            "gate": "boundary_count",
            "message": "No trust boundaries defined",
            "action_required": "FIX",
        }

    # Validate boundary IDs and types
    valid_types = ["Network", "Process", "User", "Data", "Service", "Model", "Agent"]
    boundary_ids = []

    for boundary in boundary_list:
        if isinstance(boundary, dict):
            bid = boundary.get("id", "")
            boundary_ids.append(bid)

            # Check ID format
            if not ID_PATTERNS['trust_boundary'].match(bid):
                blocking_issues.append({
                    "type": "invalid_id",
                    "id": bid,
                    "issue": "Invalid trust boundary ID format",
                    "expected": "TB-xxx (e.g., TB-001)",
                    "severity": "BLOCKING",
                })

            # Check boundary type
            btype = boundary.get("type", "")
            if btype and btype not in valid_types:
                blocking_issues.append({
                    "type": "invalid_type",
                    "id": bid,
                    "issue": f"Invalid boundary type: {btype}",
                    "expected": valid_types,
                    "severity": "BLOCKING",
                })

    # Validate interfaces (WARNING level)
    interface_list = interfaces if isinstance(interfaces, list) else interfaces.get("interfaces", [])
    for iface in interface_list:
        if isinstance(iface, dict):
            iid = iface.get("id", "")
            if iid and not ID_PATTERNS['interface'].match(iid):
                warnings.append({
                    "type": "invalid_interface_id",
                    "id": iid,
                    "issue": "Invalid interface ID format",
                    "expected": "IF-xxx",
                    "severity": "WARNING",
                })

    # Validate cross_boundary_flows reference defined boundaries (L1 fix)
    flow_list = cross_flows if isinstance(cross_flows, list) else cross_flows.get("flows", [])
    for flow in flow_list:
        if isinstance(flow, dict):
            for field in ("source_boundary", "target_boundary", "source_zone", "dest_zone"):
                ref = flow.get(field, "")
                if ref and ref not in boundary_ids:
                    warnings.append({
                        "type": "undefined_boundary_ref",
                        "flow_id": flow.get("id", "unknown"),
                        "field": field,
                        "reference": ref,
                        "issue": f"Cross-boundary flow references undefined boundary: {ref}",
                        "severity": "WARNING",
                    })

    # Validate data nodes (WARNING level)
    node_list = data_nodes if isinstance(data_nodes, list) else data_nodes.get("data_nodes", [])
    for node in node_list:
        if isinstance(node, dict):
            nid = node.get("id", "")
            if nid and not ID_PATTERNS['data_node'].match(nid):
                warnings.append({
                    "type": "invalid_data_node_id",
                    "id": nid,
                    "issue": "Invalid data node ID format",
                    "expected": "DN-xxx",
                    "severity": "WARNING",
                })

    # Determine overall status
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 3,
            "validation": "trust_boundaries",
            "passed": False,
            "boundary_count": len(boundary_list),
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 3 validation FAILED - trust boundary issues found",
            "options": [
                "[1] FIX - Correct trust boundary definitions",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    return {
        "status": "passed",
        "phase": 3,
        "validation": "trust_boundaries",
        "passed": True,
        "boundary_count": len(boundary_list),
        "boundary_ids": boundary_ids,
        "interface_count": len(interface_list),
        "data_node_count": len(node_list),
        "warnings": warnings,
        "message": f"Phase 3 validation PASSED - {len(boundary_list)} trust boundaries defined",
    }


_P4_NA_VALUES = {
    "N/A", "NA", "NOT APPLICABLE", "NON APPLICABLE", "NOT TRIGGERED", "UNTRIGGERED",
}
_P4_ASSESSED_VALUES = {
    "YES", "NO", "PARTIAL", "PASS", "PASSED", "FAIL", "FAILED",
    "GAP", "GAPS", "GAPS FOUND", "COMPLIANT", "NON COMPLIANT", "NONCOMPLIANT",
    "ADEQUATE", "INADEQUATE", "SECURE", "VULNERABLE", "IMPLEMENTED",
    "MISSING", "MITIGATED", "TRUE", "FALSE", "LOW", "MEDIUM", "HIGH", "CRITICAL",
}


def _p4_entry_assessment_state(entry: Any) -> str:
    """Classify a P4 security domain entry as 'na', 'assessed', or 'unassessed'."""
    if not isinstance(entry, dict) or not entry:
        return "unassessed"
    rating_val = entry.get("assessment_result")
    if rating_val in (None, ""):
        rating_val = entry.get("rating")
    if rating_val in (None, ""):
        rating_val = entry.get("status")
    # YAML 1.1 safe_load decodes unquoted `No`/`no` as bool False; preserve False -> "FALSE" (assessed)
    raw_up = ("" if rating_val is None else str(rating_val)).strip().upper()
    norm = re.sub(r"[-_\s]+", " ", raw_up)
    is_na_label = raw_up in _P4_NA_VALUES or norm in _P4_NA_VALUES
    is_ok_label = norm in _P4_ASSESSED_VALUES
    if norm and not (is_na_label or is_ok_label):
        return "unassessed"
    if entry.get("assessed") is False or is_na_label:
        return "na"
    if entry.get("assessed") is True or is_ok_label:
        return "assessed"
    return "unassessed"


def validate_p4_security_design(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 4 security design review completeness.

    Validation Gates (from P4-SECURITY-DESIGN-REVIEW.md):
    - BLOCKING: security_gaps block present
    - BLOCKING: All gaps have valid GAP-xxx IDs
    - BLOCKING: All gaps have domain from 16-domain list
    - WARNING: design_matrix should cover all 16 domains
    - WARNING: Each domain should have a rating
    """
    phase_data = load_phase_data(4, project_root, session_id=session_id)

    if not phase_data:
        return {
            "status": "error",
            "phase": 4,
            "message": "Phase 4 data not found. Run --extract first.",
        }

    blocks = _unwrap_blocks(phase_data)
    security_gaps = blocks.get("security_gaps", {})
    design_matrix = blocks.get("design_matrix", {})
    if not design_matrix and isinstance(security_gaps, dict):
        design_matrix = security_gaps.get("design_matrix", {})

    if not security_gaps:
        return {
            "status": "blocking",
            "phase": 4,
            "gate": "security_gaps",
            "message": "Missing security_gaps block",
            "action_required": "FIX",
        }

    blocking_issues = []
    warnings = []

    # Extract gaps list
    gaps_list = security_gaps if isinstance(security_gaps, list) else security_gaps.get("gaps", [])

    # Validate gap IDs and domains
    gap_ids = []
    gap_domains = set()

    for gap in gaps_list:
        if isinstance(gap, dict):
            gid = gap.get("id", "")
            gap_ids.append(gid)

            # Check ID format
            if gid and not ID_PATTERNS['security_gap'].match(gid):
                blocking_issues.append({
                    "type": "invalid_gap_id",
                    "id": gid,
                    "issue": "Invalid security gap ID format",
                    "expected": "GAP-xxx (e.g., GAP-001)",
                    "severity": "BLOCKING",
                })

            # Check domain
            domain = gap.get("domain", "")
            if domain:
                gap_domains.add(domain)
                if domain not in SECURITY_DOMAINS:
                    blocking_issues.append({
                        "type": "invalid_domain",
                        "id": gid,
                        "domain": domain,
                        "issue": f"Invalid security domain: {domain}",
                        "expected": SECURITY_DOMAINS,
                        "severity": "BLOCKING",
                    })

            # Check severity (accept either severity or risk_level)
            severity = gap.get("severity") or gap.get("risk_level", "")
            if severity and severity not in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                warnings.append({
                    "type": "invalid_severity",
                    "id": gid,
                    "issue": f"Non-standard severity: {severity}",
                    "expected": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                    "severity": "WARNING",
                })

    # Check design matrix coverage (WARNING)
    matrix_data = design_matrix if isinstance(design_matrix, dict) else {}
    assessed_domains = set()

    for domain in SECURITY_DOMAINS:
        domain_entry = matrix_data.get(domain, {})
        if isinstance(domain_entry, dict) and domain_entry:
            if _p4_entry_assessment_state(domain_entry) != "unassessed":
                assessed_domains.add(domain)
            else:
                blocking_issues.append({
                    "type": "missing_domain_assessment",
                    "domain": domain,
                    "issue": f"Domain {domain} missing explicit assessed boolean or completed rating/status",
                    "severity": "BLOCKING",
                })

    if not design_matrix or not assessed_domains:
        blocking_issues.append({
            "type": "missing_design_matrix",
            "issue": "Missing or empty design_matrix security domain assessments",
            "severity": "BLOCKING",
        })

    core_domains = set(SECURITY_DOMAINS[:10])
    missing_core = sorted(core_domains - assessed_domains)
    if missing_core and design_matrix:
        blocking_issues.append({
            "type": "incomplete_core_matrix",
            "issue": f"Design matrix missing core domains: {missing_core}",
            "missing_domains": missing_core,
            "severity": "BLOCKING",
        })

    missing_ext = sorted(set(SECURITY_DOMAINS[10:]) - assessed_domains)
    if missing_ext and design_matrix:
        blocking_issues.append({
            "type": "incomplete_extended_matrix",
            "issue": f"Design matrix missing {len(missing_ext)} extended domains: {missing_ext}",
            "missing_domains": missing_ext,
            "severity": "BLOCKING",
        })

    # Determine overall status
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 4,
            "validation": "security_design",
            "passed": False,
            "gap_count": len(gaps_list),
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 4 validation FAILED - security gap issues found",
            "options": [
                "[1] FIX - Correct security gap definitions",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    # P4 Coverage Verification: Check P1 module + P2 dataflow coverage
    # This is called at P4 phase boundary to ensure complete traceability
    coverage_result = verify_p4_coverage(project_root, session_id=session_id)
    coverage_warnings = []
    coverage_blockers = []

    if coverage_result.get("status") in ("FAIL", "ERROR"):
        for blocker in coverage_result.get("blockers", [coverage_result.get("error", "P4 coverage check failed")]):
            coverage_blockers.append({
                "type": "coverage_gap",
                "issue": blocker,
                "severity": "BLOCKING",
            })
    elif coverage_result.get("status") == "WARN":
        for warning in coverage_result.get("warnings", []):
            coverage_warnings.append({
                "type": "coverage_warning",
                "issue": warning,
                "severity": "WARNING",
            })

    warnings.extend(coverage_warnings)
    if coverage_blockers:
        blocking_issues.extend(coverage_blockers)
        return {
            "status": "blocking",
            "phase": 4,
            "validation": "security_design",
            "passed": False,
            "gap_count": len(gaps_list),
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "coverage_verification": {
                "p1_module_coverage": coverage_result.get("p1_module_coverage", {}),
                "p2_dataflow_coverage": coverage_result.get("p2_dataflow_coverage", {}),
                "overall_coverage_percentage": coverage_result.get("overall_coverage_percentage", 0),
            },
            "message": "Phase 4 validation FAILED - uncovered P1 modules or P2 dataflows",
            "options": [
                "[1] FIX - Cover missing modules/dataflows in P4",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    return {
        "status": "passed",
        "phase": 4,
        "validation": "security_design",
        "passed": True,
        "gap_count": len(gaps_list),
        "gap_ids": gap_ids,
        "domains_covered": list(gap_domains),
        "matrix_coverage": f"{len(assessed_domains)}/{len(SECURITY_DOMAINS)}",
        "warnings": warnings,
        "coverage_verification": {
            "p1_module_coverage": coverage_result.get("p1_module_coverage", {}),
            "p2_dataflow_coverage": coverage_result.get("p2_dataflow_coverage", {}),
            "overall_coverage_percentage": coverage_result.get("overall_coverage_percentage", 0),
        },
        "message": f"Phase 4 validation PASSED - {len(gaps_list)} security gaps documented",
    }


def validate_p5_threat_inventory(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 5 threat inventory completeness.

    Validation Gates (from P5-STRIDE-ANALYSIS.md):
    - BLOCKING: threat_inventory block present
    - BLOCKING: All threats have valid T-{STRIDE}-{Element}-{Seq} IDs
    - BLOCKING: summary.total matches actual threat count
    - BLOCKING: by_stride totals sum to total
    - WARNING: All STRIDE categories should be represented
    """
    phase_data = load_phase_data(5, project_root, session_id=session_id)

    if not phase_data:
        return {
            "status": "error",
            "phase": 5,
            "message": "Phase 5 data not found. Run --extract first.",
        }

    blocks = _unwrap_blocks(phase_data)
    threat_inventory = blocks.get("threat_inventory", {})

    if not threat_inventory:
        return {
            "status": "blocking",
            "phase": 5,
            "gate": "threat_inventory",
            "message": "Missing threat_inventory block",
            "action_required": "FIX",
        }

    blocking_issues = []
    warnings = []

    # Extract threats list
    threats_list = threat_inventory.get("threats", [])
    summary = threat_inventory.get("summary", {})

    if not threats_list:
        return {
            "status": "blocking",
            "phase": 5,
            "gate": "threat_count",
            "message": "No threats defined in threat_inventory",
            "action_required": "FIX",
        }

    # Validate threat IDs
    threat_ids = []
    stride_counts = {'S': 0, 'T': 0, 'R': 0, 'I': 0, 'D': 0, 'E': 0}

    for idx, threat in enumerate(threats_list):
        if isinstance(threat, dict):
            tid = threat.get("id", "")
            if not tid:
                blocking_issues.append({
                    "type": "missing_threat_id",
                    "index": idx,
                    "issue": "Threat entry missing required id field",
                    "severity": "BLOCKING",
                })
                continue
            threat_ids.append(tid)

            # Check ID format (support both formats)
            valid_format = (
                ID_PATTERNS['threat'].match(tid) or
                ID_PATTERNS['threat_alt'].match(tid)
            )
            if tid and not valid_format:
                blocking_issues.append({
                    "type": "invalid_threat_id",
                    "id": tid,
                    "issue": "Invalid threat ID format",
                    "expected": "T-{S|T|R|I|D|E}-{ElementID}-{Seq} (e.g., T-S-P-001-001)",
                    "severity": "BLOCKING",
                })

            # Count STRIDE category
            stride_type = threat.get("stride_type", "")
            if not stride_type and tid:
                # Extract from ID
                parts = tid.split('-')
                if len(parts) >= 2:
                    stride_type = parts[1]

            if stride_type in stride_counts:
                stride_counts[stride_type] += 1
            elif stride_type:
                warnings.append({
                    "type": "invalid_stride_type",
                    "id": tid,
                    "stride_type": stride_type,
                    "issue": f"Invalid STRIDE type: {stride_type}",
                    "expected": STRIDE_CATEGORIES,
                    "severity": "WARNING",
                })

            # Required field presence check (M6)
            THREAT_REQUIRED_FIELDS = ["element_id", "title", "description"]
            missing_fields = [f for f in THREAT_REQUIRED_FIELDS if not threat.get(f)]
            if missing_fields:
                warnings.append({
                    "type": "missing_required_fields",
                    "id": tid,
                    "missing": missing_fields,
                    "issue": f"Threat {tid} missing fields: {missing_fields}",
                    "severity": "WARNING",
                })

    # Validate summary counts
    actual_count = len(threats_list)
    declared_total = summary.get("total", 0)

    if declared_total != actual_count:
        blocking_issues.append({
            "type": "count_mismatch",
            "issue": "Threat count mismatch",
            "declared": declared_total,
            "actual": actual_count,
            "severity": "BLOCKING",
        })

    # Validate by_stride totals
    by_stride = summary.get("by_stride", {})
    stride_total = sum(by_stride.get(s, 0) for s in STRIDE_CATEGORIES)

    if by_stride and stride_total != actual_count:
        blocking_issues.append({
            "type": "stride_sum_mismatch",
            "issue": "by_stride sum doesn't match total",
            "stride_sum": stride_total,
            "actual": actual_count,
            "severity": "BLOCKING",
        })

    # Check STRIDE coverage (WARNING)
    missing_stride = [s for s in STRIDE_CATEGORIES if stride_counts[s] == 0]
    if missing_stride:
        warnings.append({
            "type": "incomplete_stride_coverage",
            "issue": f"Missing STRIDE categories: {missing_stride}",
            "stride_counts": stride_counts,
            "severity": "WARNING",
        })

    # Determine overall status
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 5,
            "validation": "threat_inventory",
            "passed": False,
            "threat_count": actual_count,
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 5 validation FAILED - threat inventory issues found",
            "options": [
                "[1] FIX - Correct threat definitions",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    # P5 Element Coverage Verification: Check P2 DFD element coverage
    # This is called at P5 phase boundary to ensure all elements have STRIDE analysis
    element_coverage = verify_p5_element_coverage(project_root, session_id=session_id)
    coverage_warnings = []

    if element_coverage.get("status") == "ERROR":
        blocking_issues.append({
            "type": "coverage_prerequisite_error",
            "issue": "; ".join(element_coverage.get("blockers", [element_coverage.get("error", "P2 element coverage prerequisites missing")])),
            "severity": "BLOCKING",
        })
    elif element_coverage.get("status") in ["FAIL", "WARN"]:
        uncovered = element_coverage.get("uncovered_elements", [])
        partial = element_coverage.get("partial_stride_elements", [])

        if uncovered:
            blocking_issues.append({
                "type": "element_coverage_gap",
                "issue": f"{len(uncovered)} P2 DFD elements have no STRIDE threats",
                "uncovered_elements": [e.get("element_id") for e in uncovered[:10]],
                "severity": "BLOCKING",
            })

        if partial:
            coverage_warnings.append({
                "type": "partial_stride_coverage",
                "issue": f"{len(partial)} elements have incomplete STRIDE coverage",
                "partial_elements": [e.get("element_id") for e in partial[:5]],
                "severity": "WARNING",
            })

    warnings.extend(coverage_warnings)
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 5,
            "validation": "threat_inventory",
            "passed": False,
            "threat_count": actual_count,
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "element_coverage_verification": {
                "overall_coverage_percentage": element_coverage.get("overall_coverage_percentage", 0),
                "stride_completeness": element_coverage.get("stride_completeness", 0),
                "element_coverage": element_coverage.get("element_coverage", {}),
            },
            "message": "Phase 5 validation FAILED - P2 DFD elements missing STRIDE threats",
            "options": [
                "[1] FIX - Add STRIDE analysis for uncovered P2 elements",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    return {
        "status": "passed",
        "phase": 5,
        "validation": "threat_inventory",
        "passed": True,
        "threat_count": actual_count,
        "stride_distribution": stride_counts,
        "warnings": warnings,
        "element_coverage_verification": {
            "overall_coverage_percentage": element_coverage.get("overall_coverage_percentage", 0),
            "stride_completeness": element_coverage.get("stride_completeness", 0),
            "element_coverage": element_coverage.get("element_coverage", {}),
        },
        "message": f"Phase 5 validation PASSED - {actual_count} threats documented",
    }


def validate_p6_validated_risks(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 6 risk validation completeness.

    Validation Gates (from P6-RISK-VALIDATION.md):
    - BLOCKING: validated_risks block present
    - BLOCKING: All risks have valid VR-xxx IDs
    - BLOCKING: All VRs have threat_refs[] (CP2)
    - BLOCKING: Count conservation formula holds (CP1)
    - WARNING: POC-xxx required for Critical/High priority
    - WARNING: attack_chains should be defined
    """
    phase_data = load_phase_data(6, project_root, session_id=session_id)

    if not phase_data:
        return {
            "status": "error",
            "phase": 6,
            "message": "Phase 6 data not found. Run --extract first.",
        }

    blocks = _unwrap_blocks(phase_data)
    validated_risks = blocks.get("validated_risks", {})
    poc_details = blocks.get("poc_details", {})
    attack_chains = blocks.get("attack_chains", {})

    if not validated_risks:
        return {
            "status": "blocking",
            "phase": 6,
            "gate": "validated_risks",
            "message": "Missing validated_risks block",
            "action_required": "FIX",
        }

    blocking_issues = []
    warnings = []

    # Extract risk list
    risk_summary = validated_risks.get("risk_summary", {})
    risk_details = validated_risks.get("risk_details", [])

    if not risk_details:
        risk_details = validated_risks.get("risks", [])

    # Validate risk IDs and threat_refs
    vr_ids = []
    all_threat_refs = []
    all_finding_gap_refs = set()
    critical_high_without_poc = []

    def _collect_ref_tokens(raw_val) -> List[str]:
        tokens: List[str] = []
        items = [raw_val] if isinstance(raw_val, str) else (raw_val if isinstance(raw_val, list) else [])
        for it in items:
            if isinstance(it, str) and it.strip():
                tokens.append(it.strip())
            elif isinstance(it, dict):
                tok = str(it.get("id") or it.get("threat_id") or it.get("gap_id") or it.get("finding_id") or "").strip()
                if tok:
                    tokens.append(tok)
        return tokens

    for risk in risk_details:
        if isinstance(risk, dict):
            vr_id = risk.get("id", "")
            vr_ids.append(vr_id)

            # Check VR ID format
            if vr_id and not ID_PATTERNS['validated_risk'].match(vr_id):
                blocking_issues.append({
                    "type": "invalid_vr_id",
                    "id": vr_id,
                    "issue": "Invalid validated risk ID format",
                    "expected": "VR-xxx (e.g., VR-001)",
                    "severity": "BLOCKING",
                })

            # Check threat_refs (CP2)
            raw_t_refs = risk.get("threat_refs") or risk.get("threat_ref") or risk.get("source_threats", [])
            norm_t_refs = _collect_ref_tokens(raw_t_refs)
            if not norm_t_refs:
                blocking_issues.append({
                    "type": "missing_threat_refs",
                    "id": vr_id,
                    "issue": "VR missing threat_refs[]",
                    "severity": "BLOCKING",
                })
            else:
                all_threat_refs.extend(norm_t_refs)

            all_finding_gap_refs.update(collect_gap_refs_from_risk(risk))
            for k in ("finding_refs", "findings"):
                for tok in _collect_ref_tokens(risk.get(k, [])):
                    all_finding_gap_refs.add(tok)

            # Check POC for Critical/High
            priority = risk.get("priority", "")
            poc_ref = risk.get("related_poc", risk.get("poc_id", ""))
            if priority in ["P0", "P1", "CRITICAL", "HIGH"] and not poc_ref:
                critical_high_without_poc.append(vr_id)

    # Check for forbidden RISK-xxx format
    risk_pattern = ID_PATTERNS['forbidden_risk']
    for risk in risk_details:
        if isinstance(risk, dict):
            for key, value in risk.items():
                if isinstance(value, str) and risk_pattern.match(value):
                    blocking_issues.append({
                        "type": "forbidden_id_format",
                        "id": value,
                        "issue": "Forbidden RISK-xxx format found (should be VR-xxx)",
                        "severity": "BLOCKING",
                    })

    # Count conservation (4-bucket detail level):
    # P5.total = verified + theoretical + pending + excluded
    # Note: CP1 checkpoint uses 2-bucket form: consolidated + excluded = total
    #        where consolidated = verified + theoretical + pending (semantically equivalent)

    # Extract excluded IDs across all keys & enforce zero active/excluded overlap (F-12)
    excluded_threat_ids, excluded_all_ids, _ = extract_excluded_sets_from_p6(validated_risks)
    active_excluded_overlap = sorted((set(all_threat_refs) & excluded_threat_ids) | (all_finding_gap_refs & excluded_all_ids))
    if active_excluded_overlap:
        blocking_issues.append({
            "type": "active_excluded_overlap",
            "ids": active_excluded_overlap[:10],
            "issue": f"Threat(s) appear in BOTH active VRs and excluded_threats: {active_excluded_overlap[:10]}",
            "severity": "BLOCKING",
        })

    # Count conservation check (basic)
    declared_counts = risk_summary.get("total_verified", 0) + \
                     risk_summary.get("total_theoretical", 0) + \
                     risk_summary.get("total_pending", 0) + \
                     risk_summary.get("total_excluded", 0)
    declared_identified = risk_summary.get("total_identified", 0)

    if declared_counts > 0 and declared_identified > 0 and declared_counts != declared_identified:
        blocking_issues.append({
            "type": "count_conservation_violation",
            "issue": "Risk summary counts do not balance (CP1 violation)",
            "identified": declared_identified,
            "sum": declared_counts,
            "hint": "Run --validate-checkpoints for full CP1 validation",
            "severity": "BLOCKING",
        })

    # POC coverage warning
    if critical_high_without_poc:
        warnings.append({
            "type": "missing_poc",
            "issue": f"{len(critical_high_without_poc)} Critical/High risks without POC",
            "risks": critical_high_without_poc[:5],
            "severity": "WARNING",
        })

    # Attack chains warning
    chains_list = attack_chains if isinstance(attack_chains, list) else attack_chains.get("chains", [])
    if not chains_list:
        warnings.append({
            "type": "missing_attack_chains",
            "issue": "No attack chains defined",
            "severity": "WARNING",
        })

    # Determine overall status
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 6,
            "validation": "validated_risks",
            "passed": False,
            "risk_count": len(risk_details),
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 6 validation FAILED - validated risk issues found",
            "options": [
                "[1] FIX - Correct risk definitions",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    # P6 Findings Coverage Verification: Check P1-P5 findings coverage + count conservation
    # This is called at P6 phase boundary to ensure complete traceability
    findings_coverage = verify_p6_findings_coverage(project_root, session_id=session_id)
    coverage_blockers = []
    coverage_warnings = []

    if findings_coverage.get("status") == "FAIL":
        for blocker in findings_coverage.get("blockers", []):
            coverage_blockers.append({
                "type": "findings_coverage_gap",
                "issue": blocker,
                "severity": "BLOCKING",
            })
        blocking_issues.extend(coverage_blockers)
    elif findings_coverage.get("status") == "WARN":
        for warning in findings_coverage.get("warnings", []):
            coverage_warnings.append({
                "type": "findings_coverage_warning",
                "issue": warning,
                "severity": "WARNING",
            })
    elif findings_coverage.get("status") not in ("PASS", "WARN"):
        err_msgs = findings_coverage.get("blockers") or [
            findings_coverage.get("error") or f"P6 findings coverage returned {findings_coverage.get('status')}"
        ]
        for blocker in err_msgs:
            coverage_blockers.append({
                "type": "findings_coverage_error",
                "issue": blocker,
                "severity": "BLOCKING",
            })
        blocking_issues.extend(coverage_blockers)

    warnings.extend(coverage_warnings)

    # Re-check for blocking issues after coverage check
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 6,
            "validation": "validated_risks",
            "passed": False,
            "risk_count": len(risk_details),
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 6 validation FAILED - validated risk issues found",
            "options": [
                "[1] FIX - Correct risk definitions",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    return {
        "status": "passed",
        "phase": 6,
        "validation": "validated_risks",
        "passed": True,
        "risk_count": len(risk_details),
        "vr_ids": vr_ids,
        "threat_ref_count": len(set(all_threat_refs)),
        "warnings": warnings,
        "findings_coverage_verification": {
            "p4_gaps_coverage": findings_coverage.get("p4_gaps_coverage", {}),
            "p5_threats_coverage": findings_coverage.get("p5_threats_coverage", {}),
            "count_conservation": findings_coverage.get("count_conservation", {}),
            "overall_coverage_percentage": findings_coverage.get("overall_coverage_percentage", 0),
        },
        "message": f"Phase 6 validation PASSED - {len(risk_details)} validated risks documented",
    }


def validate_p7_mitigation_plan(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 7 mitigation plan completeness.

    Validation Gates (from P7-MITIGATION-PLANNING.md):
    - BLOCKING: mitigation_plan block present
    - BLOCKING: All mitigations have valid MIT-xxx IDs
    - BLOCKING: All mitigations have risk_refs[] linking to VR-xxx
    - WARNING: Every VR-xxx should have at least one MIT-xxx
    - WARNING: roadmap should be defined with timeline
    """
    phase_data = load_phase_data(7, project_root, session_id=session_id)

    if not phase_data:
        return {
            "status": "error",
            "phase": 7,
            "message": "Phase 7 data not found. Run --extract first.",
        }

    blocks = _unwrap_blocks(phase_data)
    mitigation_plan = blocks.get("mitigation_plan", {})
    roadmap = blocks.get("roadmap", {})

    if not mitigation_plan:
        return {
            "status": "blocking",
            "phase": 7,
            "gate": "mitigation_plan",
            "message": "Missing mitigation_plan block",
            "action_required": "FIX",
        }

    blocking_issues = []
    warnings = []

    # Extract mitigations list
    mitigations = mitigation_plan.get("mitigations", [])

    if not mitigations:
        return {
            "status": "blocking",
            "phase": 7,
            "gate": "mitigation_count",
            "message": "No mitigations defined in mitigation_plan",
            "action_required": "FIX",
        }

    # Validate mitigation IDs and risk_refs
    mit_ids = []
    covered_vrs = set()
    mitigations_without_risk_refs = []

    for mitigation in mitigations:
        if isinstance(mitigation, dict):
            mit_id = mitigation.get("id", "")
            mit_ids.append(mit_id)

            # Check MIT ID format
            if mit_id and not ID_PATTERNS['mitigation'].match(mit_id):
                blocking_issues.append({
                    "type": "invalid_mit_id",
                    "id": mit_id,
                    "issue": "Invalid mitigation ID format",
                    "expected": "MIT-xxx (e.g., MIT-001)",
                    "severity": "BLOCKING",
                })

            # Check for forbidden M-xxx format (collision with Module)
            if mit_id and ID_PATTERNS['forbidden_mitigation'].match(mit_id):
                blocking_issues.append({
                    "type": "forbidden_mit_format",
                    "id": mit_id,
                    "issue": "M-xxx format collides with Module ID",
                    "expected": "MIT-xxx (e.g., MIT-001)",
                    "severity": "BLOCKING",
                })

            # Check risk_refs
            risk_refs = mitigation.get("risk_refs", [])
            if not risk_refs:
                mitigations_without_risk_refs.append(mit_id)
            else:
                for vr in risk_refs:
                    covered_vrs.add(vr)

            # Validate risk_refs format
            for vr in risk_refs:
                if not ID_PATTERNS['validated_risk'].match(vr):
                    warnings.append({
                        "type": "invalid_risk_ref",
                        "mitigation": mit_id,
                        "risk_ref": vr,
                        "issue": "Invalid risk reference format",
                        "expected": "VR-xxx",
                        "severity": "WARNING",
                    })

    # Mitigations without risk_refs is blocking
    if mitigations_without_risk_refs:
        blocking_issues.append({
            "type": "missing_risk_refs",
            "mitigations": mitigations_without_risk_refs,
            "issue": f"{len(mitigations_without_risk_refs)} mitigations missing risk_refs[]",
            "severity": "BLOCKING",
        })

    # Cross-validate with P6 VRs (try to load P6 for comparison)
    p6_data = load_phase_data(6, project_root, session_id=session_id)
    if p6_data:
        p6_blocks = _unwrap_blocks(p6_data)
        p6_risks = p6_blocks.get("validated_risks", {})
        risk_details = p6_risks.get("risk_details", p6_risks.get("risks", []))

        p6_vr_ids = set()
        for risk in risk_details:
            if isinstance(risk, dict):
                vr_id = risk.get("id") or risk.get("vr_id") or risk.get("risk_id", "")
                if vr_id:
                    p6_vr_ids.add(vr_id)

        uncovered_vrs = p6_vr_ids - covered_vrs
        if uncovered_vrs:
            blocking_issues.append({
                "type": "uncovered_risks",
                "issue": f"{len(uncovered_vrs)} VRs without mitigation",
                "uncovered": sorted(list(uncovered_vrs))[:10],
                "severity": "BLOCKING",
            })

    # Roadmap validation (WARNING)
    roadmap_data = roadmap if roadmap else mitigation_plan.get("roadmap", {})
    if not roadmap_data:
        warnings.append({
            "type": "missing_roadmap",
            "issue": "No roadmap defined",
            "severity": "WARNING",
        })
    else:
        # Check roadmap has timeline sections
        expected_sections = ["immediate", "short_term", "medium_term", "long_term"]
        present_sections = [s for s in expected_sections if roadmap_data.get(s)]
        if len(present_sections) < 2:
            warnings.append({
                "type": "incomplete_roadmap",
                "issue": f"Roadmap only has {len(present_sections)} timeline sections",
                "present": present_sections,
                "expected": expected_sections,
                "severity": "WARNING",
            })

    # Determine overall status
    if blocking_issues:
        return {
            "status": "blocking",
            "phase": 7,
            "validation": "mitigation_plan",
            "passed": False,
            "mitigation_count": len(mitigations),
            "blocking_issues": blocking_issues,
            "warnings": warnings,
            "message": "Phase 7 validation FAILED - mitigation plan issues found",
            "options": [
                "[1] FIX - Correct mitigation definitions",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    return {
        "status": "passed",
        "phase": 7,
        "validation": "mitigation_plan",
        "passed": True,
        "mitigation_count": len(mitigations),
        "mit_ids": mit_ids,
        "vr_coverage": len(covered_vrs),
        "warnings": warnings,
        "message": f"Phase 7 validation PASSED - {len(mitigations)} mitigations documented",
    }


def validate_phase(phase: int, project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Route to appropriate phase-specific validation function.

    Args:
        phase: Phase number (1-8)
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with validation results including:
        - status: "passed", "blocking", "warning", or "error"
        - phase: Phase number
        - passed: Boolean
        - blocking_issues: List of blocking issues (if any)
        - warnings: List of warnings (if any)
        - message: Human-readable summary
    """
    # Phase-specific validators
    validators = {
        1: validate_p1_checklist,
        2: validate_p2_l1_coverage,
        3: validate_p3_trust_boundaries,
        4: validate_p4_security_design,
        5: validate_p5_threat_inventory,
        6: validate_p6_validated_risks,
        7: validate_p7_mitigation_plan,
    }

    if phase in validators:
        return validators[phase](project_root, session_id=session_id)

    # Phase 8 uses generic validation (reports, not data blocks)
    if phase == 8:
        return _validate_p8_reports(project_root, session_id=session_id)

    # Unknown phase
    return {
        "status": "error",
        "phase": phase,
        "message": f"Unknown phase: {phase}. Valid phases are 1-8.",
    }


def _validate_p8_reports(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate Phase 8 report generation completeness.

    Checks that all 8 required reports are generated in Risk_Assessment_Report/.
    """
    report_dir = Path(project_root) / "Risk_Assessment_Report"

    if not report_dir.exists():
        return {
            "status": "blocking",
            "phase": 8,
            "gate": "report_directory",
            "message": "Risk_Assessment_Report/ directory not found",
            "action_required": "FIX",
        }

    session = load_session(project_root, session_id)
    p8_data = load_phase_data(8, project_root, session_id=session_id)
    p8_blocks = _unwrap_blocks(p8_data) if p8_data else {}
    target_sid = session_id or (session.get("session_id") if isinstance(session, dict) else None)
    manifest_sid = (
        (p8_data.get("session_id") if isinstance(p8_data, dict) else None)
        or (p8_blocks.get("session_id") if isinstance(p8_blocks, dict) else None)
    )
    if p8_data is not None and target_sid and str(manifest_sid or "") != str(target_sid):
        return {
            "status": "blocking",
            "phase": 8,
            "validation": "reports",
            "passed": False,
            "blocking_issues": [{
                "type": "session_mismatch",
                "issue": f"P8 manifest session_id ({manifest_sid!r}) does not match active session ({target_sid!r})",
                "severity": "BLOCKING",
            }],
            "message": f"Phase 8 validation FAILED - P8 manifest session_id ({manifest_sid!r}) does not match {target_sid!r}",
            "action_required": "FIX",
        }

    gen_summary = p8_blocks.get("generation_summary") if isinstance(p8_blocks.get("generation_summary"), dict) else {}
    manifest = (
        gen_summary
        or p8_blocks.get("report_manifest")
        or p8_blocks.get("deliverables")
        or p8_blocks.get("generated_reports")
        or {}
    )
    manifest_entries = []
    if isinstance(manifest, dict):
        manifest_entries = manifest.get("generated_reports", manifest.get("reports", manifest.get("files", []))) or []
    elif isinstance(manifest, list):
        manifest_entries = manifest

    # P8R (T-09) generates per-VR detailed reports in detailed/, whereas the 8-report mode
    # corresponds to --debug / manifest >4 reports (standard mode always outputs 4 core reports).
    debug_flag = bool(session and session.get("debug")) or (
        isinstance(gen_summary, dict) and str(gen_summary.get("mode", "")).lower() == "debug"
    )
    manifest_has_extra = (
        (isinstance(gen_summary.get("total_reports"), int) and gen_summary["total_reports"] > 4)
        or len(manifest_entries) > 4
    )
    detailed_mode = debug_flag or manifest_has_extra

    if detailed_mode:
        required_reports = [
            "RISK-ASSESSMENT-REPORT",
            "RISK-INVENTORY",
            "MITIGATION-MEASURES",
            "PENETRATION-TEST-PLAN",
            "ARCHITECTURE-ANALYSIS",
            "DFD-DIAGRAM",
            "COMPLIANCE-REPORT",
            "ATTACK-PATH-VALIDATION",
        ]
    else:
        required_reports = list(FINAL_REPORTS)

    found_reports = []
    missing_reports = []

    raw_proj = str((session or {}).get("project_name", "") or "")
    proj_prefix = re.sub(r"[^A-Za-z0-9-]+", "-", raw_proj.upper()).strip("-")
    excluded_parts = {".phase_working", "detailed", "archive", "archives"}

    min_report_mtime_ns = None
    if isinstance(session, dict):
        if isinstance(session.get("created_fs_mtime_ns"), int):
            min_report_mtime_ns = session["created_fs_mtime_ns"]
        elif session.get("started_at"):
            try:
                started_dt = datetime.fromisoformat(str(session["started_at"]))
                min_report_mtime_ns = int((started_dt.timestamp() - 0.05) * 1_000_000_000)
            except ValueError:
                min_report_mtime_ns = None

    # Collect files/projects claimed by sibling overlapping sessions so foreign deliverables cannot pass A's P8 check
    sibling_claims: Dict[str, Tuple[int, bool]] = {}
    same_project_sibling_exists = False
    any_sibling_exists = False
    own_man_mtime_ns: Optional[int] = None
    session_reports_dir: Optional[Path] = None
    try:
        pw_dir = _safe_working_root(project_root)
        if target_sid:
            own_sdir = _safe_session_dir(project_root, str(target_sid))
            own_man = own_sdir / "data" / "P8_report_manifest.yaml"
            if own_man.exists() and not own_man.is_symlink():
                own_man_mtime_ns = own_man.stat().st_mtime_ns
            sr_cand = own_sdir / "reports"
            if sr_cand.exists() and not sr_cand.is_symlink():
                session_reports_dir = sr_cand
        if pw_dir.exists() and not pw_dir.is_symlink():
            for sib_dir in pw_dir.iterdir():
                if not sib_dir.is_dir() or sib_dir.is_symlink() or sib_dir.name == str(target_sid):
                    continue
                any_sibling_exists = True
                sib_sess_file = sib_dir / "_session.yaml"
                sib_sess: Dict[str, Any] = {}
                if sib_sess_file.exists() and not sib_sess_file.is_symlink():
                    try:
                        sib_sess = _safe_load_yaml_unique(sib_sess_file) or {}
                    except (ValueError, yaml.YAMLError, OSError):
                        sib_sess = {}
                sib_raw_proj = str(sib_sess.get("project_name", "") or "")
                sib_prefix = re.sub(r"[^A-Za-z0-9-]+", "-", sib_raw_proj.upper()).strip("-")
                if sib_prefix == proj_prefix:
                    same_project_sibling_exists = True
                sib_man = sib_dir / "data" / "P8_report_manifest.yaml"
                if not sib_man.exists() or sib_man.is_symlink():
                    continue
                try:
                    sib_mtime_ns = sib_man.stat().st_mtime_ns
                    sib_active = (str(sib_sess.get("status", "in_progress") or "in_progress") != "completed")
                    sib_data = _safe_load_yaml_unique(sib_man) or {}
                    sib_blocks = _unwrap_blocks(sib_data)
                    sib_gen = sib_blocks.get("generation_summary") if isinstance(sib_blocks.get("generation_summary"), dict) else {}
                    sib_entries = sib_gen.get("generated_reports", []) if isinstance(sib_gen, dict) else []
                    for se in (sib_entries or []):
                        rp = (se.get("name") or se.get("path") or se.get("file") or "") if isinstance(se, dict) else (se if isinstance(se, str) else "")
                        if rp:
                            rname_u = Path(str(rp)).name.upper()
                            prev_c = sibling_claims.get(rname_u)
                            if prev_c is None or sib_mtime_ns > prev_c[0] or (sib_active and not prev_c[1]):
                                sibling_claims[rname_u] = (sib_mtime_ns, sib_active or (prev_c[1] if prev_c else False))
                except (ValueError, yaml.YAMLError, OSError):
                    continue
    except ValueError as exc:
        return {
            "status": "blocking",
            "phase": 8,
            "validation": "reports",
            "passed": False,
            "blocking_issues": [{"type": "unsafe_working_root", "issue": str(exc), "severity": "BLOCKING"}],
            "message": f"Phase 8 validation FAILED - {exc}",
            "action_required": "FIX",
        }

    report_dir_resolved = report_dir.resolve()
    manifest_entry_digests: Dict[Path, str] = {}
    for entry in (manifest_entries or []):
        if isinstance(entry, dict):
            rp = entry.get("name") or entry.get("path") or entry.get("file") or ""
            sha_v = str(entry.get("sha256") or "").strip().lower()
            if rp and sha_v:
                cand_e = Path(str(rp))
                if not cand_e.is_absolute():
                    rel_c = Path(project_root) / cand_e
                    rep_c = report_dir / cand_e
                    cand_e = rel_c if rel_c.exists() else rep_c
                try:
                    manifest_entry_digests[cand_e.resolve()] = sha_v
                except OSError:
                    continue

    # Glob once, iterate cached list (M13 fix: exclude .phase_working, detailed, archive subdirs, symlinks, stale & overlapping-session files)
    all_md_files = []
    for f in report_dir.glob("**/*.md"):
        if f.is_symlink() or any(part.lower() in excluded_parts for part in f.parts):
            continue
        try:
            f_mtime_ns = f.stat().st_mtime_ns
            f_res = f.resolve()
        except OSError:
            continue
        if min_report_mtime_ns is not None and f_mtime_ns < min_report_mtime_ns:
            continue
        fname_up = f.name.upper()
        exp_sha = manifest_entry_digests.get(f_res)
        try:
            f_bytes = f.read_bytes()
            f_sha = hashlib.sha256(f_bytes).hexdigest()
        except OSError:
            continue
        # H11: A manifest SHA-256 that contradicts on-disk bytes always invalidates ownership
        if exp_sha and f_sha != exp_sha:
            continue

        sib_claim = sibling_claims.get(fname_up)
        is_unprefixed_shared = any_sibling_exists and (not proj_prefix or not fname_up.startswith(f"{proj_prefix}-"))
        require_provenance = (sib_claim is not None) or same_project_sibling_exists or is_unprefixed_shared
        if require_provenance:
            f_text = f_bytes.decode("utf-8", errors="ignore")
            declared_sids: Set[str] = set()
            # Frontmatter must literally begin at raw byte 0 (preventing non-UTF-8 prefix bytes from stripping before match)
            fm_match = (
                re.match(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", f_text, flags=re.DOTALL)
                if f_bytes.startswith((b"---\n", b"---\r\n"))
                else None
            )
            md_body = f_text
            if fm_match:
                try:
                    fm_data = _safe_load_yaml_unique(fm_match.group(1))
                except (ValueError, yaml.YAMLError):
                    fm_data = None
                if isinstance(fm_data, dict):
                    md_body = f_text[fm_match.end():]
                    top_sid = fm_data.get("session_id")
                    if isinstance(top_sid, (str, int)) and not isinstance(top_sid, bool):
                        top_sid_s = str(top_sid).strip()
                        if re.fullmatch(r"[A-Za-z0-9_.-]+", top_sid_s):
                            declared_sids.add(top_sid_s)
            # Parse body via CommonMark AST + stdlib HTMLParser keeping RCDATA state across paragraphs while isolating blocks (H11)
            comment_nodes: List[str] = []

            class _CommentCollector(HTMLParser):
                _RCDATA_TAGS = ("textarea", "title", "xmp", "iframe", "noembed", "noframes", "style", "script")

                def __init__(self) -> None:
                    super().__init__(convert_charrefs=False)

                def handle_starttag(self, tag: str, attrs: Any) -> None:
                    if tag.lower() in self._RCDATA_TAGS:
                        self.set_cdata_mode(tag.lower())

                def handle_comment(self, data: str) -> None:
                    comment_nodes.append(data)

            try:
                from markdown_it import MarkdownIt
                inline_collector = _CommentCollector()
                for tok in MarkdownIt("commonmark").parse(md_body):
                    if tok.type == "html_block" and tok.content:
                        if inline_collector.cdata_elem is not None:
                            inline_collector.feed(tok.content)
                        else:
                            blk_collector = _CommentCollector()
                            blk_collector.feed(tok.content)
                            blk_collector.close()
                    elif tok.children:
                        inline_html = "".join(
                            child.content
                            for child in tok.children
                            if child.type == "html_inline" and child.content
                        )
                        if inline_html:
                            inline_collector.feed(inline_html)
                inline_collector.close()
            except ImportError:
                # Fail closed on body HTML comments when markdown-it-py is absent; rely on manifest sha256, session/reports/, or byte-0 frontmatter
                pass
            for comment_text in comment_nodes:
                for m in re.finditer(
                    r"\bsession_id\s*[:=]\s*['\"]?([A-Za-z0-9_.-]+)['\"]?",
                    comment_text,
                    flags=re.IGNORECASE,
                ):
                    declared_sids.add(m.group(1))

            if declared_sids and (not target_sid or declared_sids != {str(target_sid)}):
                continue

            f_owned_by_curr = False
            try:
                if exp_sha and f_sha == exp_sha:
                    f_owned_by_curr = True
                elif target_sid and str(target_sid) in declared_sids:
                    f_owned_by_curr = True
                elif session_reports_dir is not None:
                    sr_copy = session_reports_dir / f.name
                    if sr_copy.exists() and not sr_copy.is_symlink() and hashlib.sha256(sr_copy.read_bytes()).hexdigest() == f_sha:
                        f_owned_by_curr = True
            except OSError:
                f_owned_by_curr = False
            if not f_owned_by_curr:
                continue
        all_md_files.append(f)

    manifest_matched_names: Set[str] = set()
    if manifest_entries:
        for entry in manifest_entries:
            rel_path = (entry.get("name") or entry.get("path") or entry.get("file") or "") if isinstance(entry, dict) else (entry if isinstance(entry, str) else "")
            if rel_path:
                manifest_matched_names.add(Path(str(rel_path)).name.upper())

    # Verify explicit paths, statuses & resolved-file digest/provenance in P8 manifest before matching required_reports
    valid_md_resolved = {f.resolve(): f for f in all_md_files}
    verified_manifest_resolved: Set[Path] = set()
    for entry in manifest_entries:
        entry_sha = ""
        if isinstance(entry, dict):
            entry_status = str(entry.get("status", "")).strip().lower()
            entry_sha = str(entry.get("sha256") or "").strip().lower()
            rel_path = entry.get("name") or entry.get("path") or entry.get("file") or ""
            if entry_status in ("failed", "error", "missing", "pending") and rel_path and str(rel_path) not in missing_reports:
                missing_reports.append(f"{rel_path} (status={entry_status})")
                continue
        else:
            rel_path = entry if isinstance(entry, str) else ""
        if rel_path:
            candidate = Path(rel_path)
            if not candidate.is_absolute():
                rel_candidate = Path(project_root) / rel_path
                rep_candidate = report_dir / rel_path
                candidate = rel_candidate if rel_candidate.exists() else rep_candidate
            if not candidate.exists() or candidate.is_symlink() or not candidate.is_file():
                if str(rel_path) not in missing_reports:
                    missing_reports.append(str(rel_path))
                continue
            try:
                cand_res = candidate.resolve()
                cand_res.relative_to(report_dir_resolved)
            except (OSError, ValueError):
                if str(rel_path) not in missing_reports:
                    missing_reports.append(f"{rel_path} (outside_report_dir)")
                continue
            if entry_sha:
                try:
                    cand_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
                except OSError:
                    cand_sha = ""
                if cand_sha != entry_sha:
                    missing_reports.append(f"{rel_path} (sha256_mismatch)")
                    continue
            if candidate.suffix.lower() == ".md" and cand_res not in valid_md_resolved:
                missing_reports.append(f"{rel_path} (unverified_or_foreign)")
                continue
            verified_manifest_resolved.add(cand_res)

    for report_name in required_reports:
        rep_u = report_name.upper()
        found = False
        for f in all_md_files:
            fname_u = f.name.upper()
            matches_project = (
                fname_u == f"{rep_u}.MD"
                or (bool(proj_prefix) and fname_u == f"{proj_prefix}-{rep_u}.MD")
                or (not proj_prefix and rep_u in fname_u)
            )
            if matches_project and (not manifest_entries or f.resolve() in verified_manifest_resolved):
                found = True
                found_reports.append(f.name)
                break
        if not found:
            missing_reports.append(report_name)

    if not p8_data:
        missing_reports.append("P8_report_manifest.yaml")
    elif not manifest_entries or not manifest_matched_names:
        missing_reports.append("P8_report_manifest.generation_summary.generated_reports")

    if missing_reports:
        return {
            "status": "blocking",
            "phase": 8,
            "validation": "reports",
            "passed": False,
            "found_reports": found_reports,
            "missing_reports": missing_reports,
            "message": f"Phase 8 validation FAILED - {len(missing_reports)} reports missing",
            "options": [
                "[1] FIX - Generate missing reports",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }

    # P8 Attack Path Coverage Verification: Check pentest covers P6 attack paths
    # This is called at P8 phase boundary to ensure complete test coverage
    attack_coverage = verify_p8_attack_coverage(project_root, session_id=session_id)
    if attack_coverage.get("status") in ("ERROR", "FAIL"):
        return {
            "status": "blocking",
            "phase": 8,
            "validation": "reports",
            "passed": False,
            "found_reports": found_reports,
            "blocking_issues": [{"type": "attack_coverage_error", "issue": "; ".join(attack_coverage.get("blockers", [attack_coverage.get("error", "P8 attack coverage failed")])), "severity": "BLOCKING"}],
            "message": f"Phase 8 validation FAILED - {attack_coverage.get('status')}: attack coverage incomplete",
            "options": [
                "[1] FIX - Ensure P6 risk/path/chain coverage in P8 test plan",
                "[2] ACCEPT - Acknowledge limitations and continue",
                "[3] ABORT - Terminate session",
            ],
        }
    coverage_warnings = []

    if attack_coverage.get("status") in ["FAIL", "WARN"]:
        ap_uncovered = attack_coverage.get("attack_paths", {}).get("uncovered_paths", [])
        ac_uncovered = attack_coverage.get("attack_chains", {}).get("uncovered_chains", [])

        if ap_uncovered:
            coverage_warnings.append({
                "type": "attack_path_coverage_gap",
                "issue": f"{len(ap_uncovered)} P6 attack paths have no test cases",
                "uncovered_paths": ap_uncovered[:5],
                "severity": "WARNING",
            })

        if ac_uncovered:
            coverage_warnings.append({
                "type": "attack_chain_coverage_gap",
                "issue": f"{len(ac_uncovered)} P6 attack chains have no test scenarios",
                "uncovered_chains": ac_uncovered[:5],
                "severity": "WARNING",
            })

    return {
        "status": "passed",
        "phase": 8,
        "validation": "reports",
        "passed": True,
        "found_reports": found_reports,
        "warnings": coverage_warnings,
        "attack_coverage_verification": {
            "attack_paths": attack_coverage.get("attack_paths", {}),
            "attack_chains": attack_coverage.get("attack_chains", {}),
            "validated_risks": attack_coverage.get("validated_risks", {}),
            "overall_coverage_percentage": attack_coverage.get("overall_coverage_percentage", 0),
        },
        "message": f"Phase 8 validation PASSED - all {len(required_reports)} reports generated",
    }


# ============================================================================
# Aggregation Functions
# ============================================================================

def aggregate_phases(
    phases: List[int],
    project_root: str,
    format_type: str = "summary",
    session_id: Optional[str] = None
) -> Dict:
    """
    Aggregate data from multiple phases.

    Args:
        phases: List of phase numbers to aggregate
        project_root: Project root directory
        format_type: "summary" or "full"
        session_id: Optional session ID

    Returns:
        Aggregated data
    """
    result = {
        "phases_requested": phases,
        "phases_found": [],
        "phases_missing": [],
        "aggregated_data": {},
    }

    for phase in phases:
        phase_data = load_phase_data(phase, project_root, session_id=session_id)

        if phase_data:
            result["phases_found"].append(phase)

            if format_type == "summary":
                # Summary: block names and counts only
                blocks = _unwrap_blocks(phase_data)
                result["aggregated_data"][f"phase{phase}"] = {
                    "extracted_at": phase_data.get("extracted_at"),
                    "blocks": {
                        name: _count_items(data)
                        for name, data in blocks.items()
                    },
                }
            else:
                # Full: include all data
                result["aggregated_data"][f"phase{phase}"] = phase_data
        else:
            result["phases_missing"].append(phase)

    result["complete"] = len(result["phases_missing"]) == 0

    return result


# ============================================================================
# Count Conservation Validation (CP1/CP2/CP3)
# Migrated from validate_count_conservation.py v2.1.0
# NOTE (M12): CP validators use UPPERCASE status (PASS/FAIL/WARN) per migration origin.
# Phase validators use lowercase (passed/blocking/error/warning). Consumers at
# boundaries must use the correct case; main() normalizes via .lower() for exit codes.
# ============================================================================

# Regex patterns for content parsing (from validate_count_conservation.py)
_THREAT_PATTERN = re.compile(r'T-[STRIDE]-(?:[A-Z]+-)?[A-Z0-9]+-\d{3}(?:-\d{3})?')
_VR_PATTERN = re.compile(r'VR-\d{3,}')  # L2: 3+ digits for >999 VRs
_TOTAL_PATTERN = re.compile(r'(?:total|总数|总计)[\s:]*(\d+)', re.IGNORECASE)
_THREAT_REF_PATTERN = re.compile(r'threat_refs?\s*[:\|]\s*\[?([^\]\n]+)\]?', re.IGNORECASE)


# ============================================================================
# Markdown Parsing Functions (backward compatibility with validate_count_conservation.py)
# ============================================================================

def extract_threat_ids_from_markdown(content: str) -> Tuple[int, List[str]]:
    """
    Extract threat IDs from P5 markdown content (backward compatibility).

    This function replicates the regex-based parsing from validate_count_conservation.py
    for direct markdown file analysis without phase_data extraction.

    Args:
        content: Raw markdown content of P5-STRIDE-THREATS.md

    Returns:
        Tuple of (declared_total, list_of_threat_ids)
    """
    threats = []

    # Look for threat IDs in format T-X-XXX-NNN
    matches = _THREAT_PATTERN.findall(content)
    threats = list(set(matches))  # Unique threats

    # Try to find total count from summary section
    total_match = _TOTAL_PATTERN.search(content)

    if total_match:
        declared_total = int(total_match.group(1))
    else:
        declared_total = len(threats)

    return declared_total, threats


def extract_vr_mapping_from_markdown(content: str) -> Dict[str, List[str]]:
    """
    Extract VR mapping from P6 markdown content (backward compatibility).

    This function replicates the regex-based parsing from validate_count_conservation.py.

    Args:
        content: Raw markdown content of P6-RISK-VALIDATION.md

    Returns:
        Dict mapping VR IDs to their threat_refs
    """
    vr_mapping = {}

    # Split by VR entries and extract refs
    lines = content.split('\n')
    current_vr = None

    for line in lines:
        vr_match = _VR_PATTERN.search(line)
        if vr_match:
            current_vr = vr_match.group()
            if current_vr not in vr_mapping:
                vr_mapping[current_vr] = []

        ref_match = _THREAT_REF_PATTERN.search(line)
        if ref_match and current_vr:
            refs = ref_match.group(1)
            # Parse comma-separated threat IDs
            threat_ids = _THREAT_PATTERN.findall(refs)
            vr_mapping[current_vr].extend(threat_ids)

    # Deduplicate
    for vr_id in vr_mapping:
        vr_mapping[vr_id] = list(set(vr_mapping[vr_id]))

    return vr_mapping


def extract_excluded_from_markdown(content: str) -> List[str]:
    """
    Extract excluded threats from P6 markdown content (backward compatibility).

    Args:
        content: Raw markdown content of P6-RISK-VALIDATION.md

    Returns:
        List of excluded threat IDs
    """
    excluded = []

    # Look for excluded section - stop at:
    # - ## or higher level heading
    # - ``` code block start
    # - End of file
    excluded_section = re.search(
        r'##[^\n]*[Ee]xcluded[^\n]*\n(.*?)(?=\n#{2,}|\n```|\Z)',
        content,
        re.DOTALL
    )

    if excluded_section:
        section_content = excluded_section.group(1)
        threat_ids = _THREAT_PATTERN.findall(section_content)
        excluded = list(set(threat_ids))

    # Also check for inline "excluded_threats:" list (not under a heading)
    if not excluded:
        inline_section = re.search(
            r'excluded_threats?\s*:\s*\n((?:[-*]\s*T-[STRIDE]-[^\n]+\n?)+)',
            content,
            re.IGNORECASE
        )
        if inline_section:
            threat_ids = _THREAT_PATTERN.findall(inline_section.group(1))
            excluded = list(set(threat_ids))

    return excluded


def extract_vr_ids_from_markdown(content: str) -> List[str]:
    """
    Extract all unique VR IDs from P6 markdown content (backward compatibility).

    Args:
        content: Raw markdown content of P6-RISK-VALIDATION.md

    Returns:
        Sorted list of unique VR IDs
    """
    matches = _VR_PATTERN.findall(content)
    return sorted(list(set(matches)))


# ============================================================================
# Main Checkpoint Validation Functions
# ============================================================================

def validate_cp1_threat_conservation(
    project_root: str,
    markdown_mode: bool = False,
    session_id: Optional[str] = None
) -> Dict:
    """
    CP1: Validate P5 → P6 threat count conservation.

    Formula: consolidated + excluded = p5_total

    Args:
        project_root: Project root directory
        markdown_mode: If True, parse from raw Markdown files instead of phase_data
        session_id: Optional session ID

    Returns:
        Dict with checkpoint, status (PASS/FAIL/WARN), details, message
    """
    report_dir = Path(project_root) / "Risk_Assessment_Report"

    if markdown_mode:
        # Find and read markdown files directly
        p5_file = None
        p6_file = None

        for f in report_dir.glob('**/*.md'):
            if f.is_symlink() or any(part.lower() in (".phase_working", "detailed", "archive", "archives") for part in f.parts):
                continue
            name = f.name.upper()
            if 'P5' in name or 'STRIDE-THREAT' in name:
                p5_file = f
            elif 'P6' in name or 'RISK-VALIDATION' in name:
                p6_file = f

        if not p5_file:
            return {
                "checkpoint": "CP1",
                "status": "WARN",
                "message": "P5 markdown file not found",
                "details": {"report_dir": str(report_dir)},
            }

        if not p6_file:
            return {
                "checkpoint": "CP1",
                "status": "WARN",
                "message": "P6 markdown file not found",
                "details": {"report_dir": str(report_dir)},
            }

        p5_content = _safe_read_bytes(p5_file, allowed_root=Path(project_root)).decode('utf-8')
        p6_content = _safe_read_bytes(p6_file, allowed_root=Path(project_root)).decode('utf-8')

        p5_total, p5_threats = extract_threat_ids_from_markdown(p5_content)
        vr_mapping = extract_vr_mapping_from_markdown(p6_content)
        excluded = extract_excluded_from_markdown(p6_content)

    else:
        # Use phase_data
        p5_data = load_phase_data(5, project_root, session_id=session_id)
        p6_data = load_phase_data(6, project_root, session_id=session_id)

        if not p5_data:
            return {
                "checkpoint": "CP1",
                "status": "WARN",
                "message": "Phase 5 data not found. Run --extract on P5 markdown first.",
                "details": {"hint": "python phase_data.py --extract P5-STRIDE-THREATS.md --phase 5"},
            }

        if not p6_data:
            return {
                "checkpoint": "CP1",
                "status": "WARN",
                "message": "Phase 6 data not found. Run --extract on P6 markdown first.",
                "details": {"hint": "python phase_data.py --extract P6-RISK-VALIDATION.md --phase 6"},
            }

        p5_total, p5_threats = extract_threat_ids_from_phase_data(p5_data)
        vr_mapping = extract_vr_mapping_from_phase_data(p6_data)
        excluded = extract_excluded_from_phase_data(p6_data)

    # Consolidate all threat_refs from VRs
    consolidated = []
    for refs in vr_mapping.values():
        consolidated.extend(refs)
    consolidated = list(set(consolidated))

    # Detect overlap between active consolidated threats and excluded threats BEFORE union/subtraction (F-12, AR-102)
    overlap = set(consolidated) & set(excluded)
    active_excluded_overlap = sorted(overlap)

    # Calculate using union to avoid double-counting overlapping threats
    consolidated_count = len(consolidated)
    excluded_count = len(excluded)
    all_accounted = set(consolidated) | set(excluded)
    total_accounted = len(all_accounted)

    details = {
        "p5_total": p5_total,
        "consolidated": consolidated_count,
        "excluded": excluded_count,
        "p6_excluded": excluded_count,
        "accounted": total_accounted,
        "formula": f"{consolidated_count} consolidated + {excluded_count} excluded = {total_accounted} unique",
    }

    if active_excluded_overlap:
        details["overlap"] = active_excluded_overlap
        details["active_excluded_overlap"] = active_excluded_overlap
        details["overlap_warning"] = (
            f"{len(active_excluded_overlap)} threat(s) appear in BOTH active VRs and excluded_threats: "
            f"{active_excluded_overlap}"
        )
        return {
            "checkpoint": "CP1",
            "status": "FAIL",
            "message": (
                f"Threat disposition conflict: {len(active_excluded_overlap)} threat(s) cannot be both active and excluded"
            ),
            "details": details,
        }

    # Exact ID set conservation check (reject missing or unknown/forged IDs even when P5 yields 0 IDs)
    p5_set = set(p5_threats)
    missing_ids = sorted(p5_set - all_accounted)
    unknown_ids = sorted(all_accounted - p5_set)
    if missing_ids or unknown_ids:
        details["missing_ids"] = missing_ids
        details["unknown_ids"] = unknown_ids
        return {
            "checkpoint": "CP1",
            "status": "FAIL",
            "message": f"Threat ID set conservation failed: {len(missing_ids)} missing, {len(unknown_ids)} unknown IDs",
            "details": details,
        }

    # Determine status
    if total_accounted == p5_total:
        return {
            "checkpoint": "CP1",
            "status": "PASS",
            "message": f"Count conservation verified: {consolidated_count} + {excluded_count} = {p5_total}",
            "details": details,
        }
    elif total_accounted < p5_total:
        missing = p5_total - total_accounted
        return {
            "checkpoint": "CP1",
            "status": "FAIL",
            "message": f"Missing {missing} threats! Expected {p5_total}, got {total_accounted}",
            "details": details,
        }
    else:
        excess = total_accounted - p5_total
        return {
            "checkpoint": "CP1",
            "status": "FAIL",
            "message": f"Excess {excess} threats counted. Expected {p5_total}, got {total_accounted}",
            "details": details,
        }


def validate_id_formats_in_phase(
    phase: int,
    project_root: str,
    session_id: Optional[str] = None
) -> Dict:
    """
    Validate ID formats in a specific phase.

    Checks:
    - Forbidden RISK-xxx (should be VR-xxx)
    - Non-compliant threat IDs

    Args:
        phase: Phase number (5 or 6 typically)
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with status (PASS/FAIL), details, and issues found
    """
    report_dir = Path(project_root) / "Risk_Assessment_Report"

    # Try auto-detection (prefers session_dir first) and fallback to Risk_Assessment_Report glob
    phase_file = _auto_detect_markdown_file(phase, project_root, session_id=session_id)
    if not phase_file and not report_dir.is_symlink():
        for f in report_dir.glob('**/*.md'):
            if f.is_symlink() or any(part.lower() in (".phase_working", "detailed", "archive", "archives") for part in f.parts):
                continue
            name = f.name.upper()
            if f'P{phase}' in name:
                phase_file = f
                break
    if phase_file and phase_file.is_symlink():
        return {
            "validation": "id_formats",
            "phase": phase,
            "status": "ERROR",
            "message": f"Symlink phase file rejected: {phase_file}",
        }

    if not phase_file:
        return {
            "validation": "id_formats",
            "phase": phase,
            "status": "WARN",
            "message": f"Phase {phase} markdown file not found",
        }

    content = phase_file.read_text(encoding='utf-8')

    issues = []

    # Check for RISK-xxx (should be VR-xxx)
    risk_ids = re.findall(r'\bRISK-\d+\b', content)
    if risk_ids:
        issues.append({
            "type": "forbidden_risk_id",
            "message": f"Found forbidden RISK-xxx IDs: {list(set(risk_ids))[:5]}",
            "count": len(set(risk_ids)),
            "hint": "Use VR-xxx format instead of RISK-xxx",
        })

    # Check for T-X-CATEGORY-xxx (should keep ElementID)
    bad_threat_ids = re.findall(r'\bT-[STRIDE]-[A-Z]{3,}-\d{3}\b', content)
    # Filter out valid ElementID patterns (which have digits in ElementID)
    truly_bad = [t for t in bad_threat_ids if not re.match(r'T-[STRIDE]-[A-Z]+\d+-\d{3}', t)]
    if truly_bad:
        issues.append({
            "type": "non_compliant_threat_id",
            "message": f"Found non-compliant threat IDs: {list(set(truly_bad))[:5]}",
            "count": len(set(truly_bad)),
            "hint": "Threat IDs should be T-X-ElementID-NNN (e.g., T-S-P1-001)",
        })

    if issues:
        return {
            "validation": "id_formats",
            "phase": phase,
            "status": "FAIL",
            "message": " | ".join([i["message"] for i in issues]),
            "details": {"issues": issues},
        }

    return {
        "validation": "id_formats",
        "phase": phase,
        "status": "PASS",
        "message": "All ID formats compliant",
        "details": {"file_checked": str(phase_file)},
    }


def validate_all_checkpoints(
    project_root: str,
    markdown_mode: bool = False,
    session_id: Optional[str] = None
) -> Dict:
    """
    Execute all checkpoint validations (CP1 + CP2 + CP3).

    Args:
        project_root: Project root directory
        markdown_mode: If True, use markdown parsing mode for CP1/CP2
        session_id: Optional session ID

    Returns:
        Dict with overall_status, individual checkpoint results, summary
    """
    results = {
        "validation": "all_checkpoints",
        "checkpoints": {},
        "blocking_failures": 0,
        "warnings": 0,
    }

    # Run all checkpoints
    cp1_result = validate_cp1_threat_conservation(project_root, markdown_mode, session_id=session_id)
    cp2_result = validate_cp2_vr_threat_refs(project_root, markdown_mode, session_id=session_id)
    cp3_result = validate_cp3_report_conservation(project_root, session_id=session_id, markdown_mode=markdown_mode)

    results["checkpoints"]["cp1"] = cp1_result
    results["checkpoints"]["cp2"] = cp2_result
    results["checkpoints"]["cp3"] = cp3_result

    # Count failures and warnings
    for cp_result in [cp1_result, cp2_result, cp3_result]:
        if cp_result["status"] == "FAIL":
            results["blocking_failures"] += 1
        elif cp_result["status"] == "WARN":
            results["warnings"] += 1

    # Determine overall status
    if results["blocking_failures"] > 0:
        results["overall_status"] = "FAIL"
        results["message"] = f"{results['blocking_failures']} checkpoint(s) failed"
    elif results["warnings"] > 0:
        results["overall_status"] = "WARN"
        results["message"] = f"All checkpoints passed with {results['warnings']} warning(s)"
    else:
        results["overall_status"] = "PASS"
        results["message"] = "All checkpoints passed"

    results["checked_at"] = datetime.now().isoformat()

    return results


def validate_workflow_complete(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Validate complete workflow data integrity.

    Checks:
    1. All phases are extracted
    2. Phase-specific validations pass (P1 checklist, P2 L1 coverage)
    3. All checkpoints pass (CP1, CP2, CP3)
    4. ID formats are compliant
    5. Ready for report generation

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with overall workflow validation status
    """
    results = {
        "validation": "workflow",
        "phases": {},
        "phase_validations": {},
        "checkpoints": {},
        "id_validations": {},
        "blockers": [],
        "warnings": [],
    }

    # Check phase extraction status
    for phase in range(1, 9):
        phase_data = load_phase_data(phase, project_root, session_id=session_id)
        results["phases"][phase] = {
            "extracted": phase_data is not None,
            "has_blocks": bool(_unwrap_blocks(phase_data)) if phase_data else False,
        }

        if not phase_data and phase <= 7:  # P8 is report generation
            results["blockers"].append(f"Phase {phase} data not extracted")

    # Phase-specific validations across P1..P7
    val_key_map = {1: "p1_checklist", 2: "p2_l1_coverage"}
    for phase in range(1, 8):
        if results["phases"].get(phase, {}).get("extracted"):
            p_val = validate_phase(phase, project_root, session_id=session_id)
            p_status = p_val.get("status", "error")
            results["phase_validations"][val_key_map.get(phase, f"phase{phase}")] = p_status
            if p_status in ("blocking", "error"):
                results["blockers"].append(f"Phase {phase} validation failed: {p_val.get('message', p_status)}")

    # Checkpoint validations
    if results["phases"].get(5, {}).get("extracted") and results["phases"].get(6, {}).get("extracted"):
        cp1 = validate_cp1_threat_conservation(project_root, session_id=session_id)
        cp2 = validate_cp2_vr_threat_refs(project_root, session_id=session_id)
        cp3 = validate_cp3_report_conservation(project_root, session_id=session_id)

        results["checkpoints"] = {
            "cp1": cp1["status"],
            "cp2": cp2["status"],
            "cp3": cp3["status"],
        }

        if cp1["status"] == "FAIL":
            results["blockers"].append(f"CP1 failed: {cp1['message']}")
        if cp2["status"] == "FAIL":
            results["blockers"].append(f"CP2 failed: {cp2['message']}")
        if cp3["status"] == "FAIL":
            results["blockers"].append(f"CP3 failed: {cp3['message']}")

    # ID format validations
    for phase in [5, 6]:
        if results["phases"].get(phase, {}).get("extracted"):
            id_val = validate_id_formats_in_phase(phase, project_root, session_id=session_id)
            results["id_validations"][f"phase{phase}"] = id_val["status"]
            if id_val["status"] == "FAIL":
                results["warnings"].append(f"Phase {phase} ID format issues: {id_val['message']}")

    # Determine overall status
    if results["blockers"]:
        results["overall_status"] = "BLOCKED"
        results["ready_for_report"] = False
        results["message"] = f"Workflow blocked: {len(results['blockers'])} issue(s)"
    elif results["warnings"]:
        results["overall_status"] = "READY_WITH_WARNINGS"
        results["ready_for_report"] = True
        results["message"] = f"Workflow ready with {len(results['warnings'])} warning(s)"
    else:
        results["overall_status"] = "READY"
        results["ready_for_report"] = True
        results["message"] = "Workflow validation PASSED - ready for Phase 8 report generation"

    results["checked_at"] = datetime.now().isoformat()

    return results


# ============================================================================
# End-to-End Coverage Verification Functions
# ============================================================================
# These functions implement end-to-end data traceability verification:
# - P4 must cover P1 modules + P2 data flows
# - P5 must cover ALL P2 DFD elements with STRIDE analysis
# - P6 must cover ALL P1-P5 findings with count conservation
# - P8 penetration test must cover P6 attack paths/chains
# ============================================================================

def verify_p4_coverage(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Verify P4 Security Design Review coverage of P1 modules and P2 data flows.

    Formula: ∀ M-xxx ∈ P1 → ∃ GAP ∈ P4 : references(M-xxx)
             ∀ DF-xxx ∈ P2 → ∃ GAP ∈ P4 : references(DF-xxx)

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with verification status, coverage metrics, and uncovered items
    """
    result = {
        "verification": "p4_coverage",
        "status": "UNKNOWN",
        "p1_module_coverage": {},
        "p2_dataflow_coverage": {},
        "overall_coverage_percentage": 0.0,
        "uncovered_modules": [],
        "uncovered_dataflows": [],
        "blockers": [],
        "warnings": [],
    }

    try:
        # Load P1, P2, P4 data
        p1_data = load_phase_data(1, project_root, session_id)
        p2_data = load_phase_data(2, project_root, session_id)
        p4_data = load_phase_data(4, project_root, session_id)

        if not p1_data:
            result["status"] = "ERROR"
            result["blockers"].append("P1 data not found")
            return result

        if not p2_data:
            result["status"] = "ERROR"
            result["blockers"].append("P2 data not found")
            return result

        if not p4_data:
            result["status"] = "ERROR"
            result["blockers"].append("P4 data not found")
            return result

        # Extract P1 modules
        p1_blocks = _unwrap_blocks(p1_data)
        module_inventory = p1_blocks.get("module_inventory", {})
        modules = module_inventory.get("modules", [])
        if isinstance(modules, dict):
            modules = list(modules.values())

        p1_module_ids = set()
        for module in modules:
            if isinstance(module, dict):
                mod_id = module.get("id", module.get("path", ""))
                if mod_id:
                    p1_module_ids.add(mod_id)

        # Extract P2 data flows
        p2_blocks = _unwrap_blocks(p2_data)
        dfd_elements = p2_blocks.get("dfd_elements", {})
        data_flows_block = p2_blocks.get("data_flows", {})

        p2_dataflow_ids = set()

        # From dfd_elements (both generic elements[] and category-keyed data_flows[])
        if isinstance(dfd_elements, dict):
            elements = dfd_elements.get("elements", [])
            if isinstance(elements, list):
                for elem in elements:
                    if isinstance(elem, dict) and elem.get("type") == "DataFlow":
                        df_id = elem.get("id", "")
                        if df_id:
                            p2_dataflow_ids.add(df_id)
            cat_flows = dfd_elements.get("data_flows", [])
            if isinstance(cat_flows, list):
                for flow in cat_flows:
                    if isinstance(flow, dict):
                        df_id = flow.get("id", "")
                        if df_id:
                            p2_dataflow_ids.add(df_id)

        # From data_flows block
        flows = data_flows_block if isinstance(data_flows_block, list) else data_flows_block.get("flows", [])
        if isinstance(flows, list):
            for flow in flows:
                if isinstance(flow, dict):
                    df_id = flow.get("id", "")
                    if df_id:
                        p2_dataflow_ids.add(df_id)

        # Extract P4 security gaps and their references
        p4_blocks = _unwrap_blocks(p4_data)
        security_gaps = p4_blocks.get("security_gaps", {})
        gaps = security_gaps if isinstance(security_gaps, list) else security_gaps.get("gaps", [])
        if isinstance(gaps, dict):
            gaps = list(gaps.values())

        # Collect all module and dataflow references from P4 gaps
        p4_module_refs = set()
        p4_dataflow_refs = set()

        for gap in gaps:
            if not isinstance(gap, dict):
                continue

            # Check affected_modules, module_refs, or location fields
            affected_modules = gap.get("affected_modules", [])
            if isinstance(affected_modules, list):
                p4_module_refs.update(affected_modules)
            elif isinstance(affected_modules, str):
                p4_module_refs.add(affected_modules)

            module_refs = gap.get("module_refs", gap.get("modules", []))
            if isinstance(module_refs, list):
                p4_module_refs.update(module_refs)
            elif isinstance(module_refs, str):
                p4_module_refs.add(module_refs)

            location = gap.get("location", "")
            if location and isinstance(location, str):
                # Extract M-xxx patterns from location
                for match in re.findall(r'M-\d{3}', location):
                    p4_module_refs.add(match)

            # Check dataflow references
            dataflow_refs = gap.get("dataflow_refs", gap.get("data_flows", []))
            if isinstance(dataflow_refs, list):
                p4_dataflow_refs.update(dataflow_refs)
            elif isinstance(dataflow_refs, str):
                p4_dataflow_refs.add(dataflow_refs)

            # Check affected_elements for both M-xxx and DF-xxx IDs
            affected_elements = gap.get("affected_elements", [])
            if isinstance(affected_elements, str):
                affected_elements = [affected_elements]
            if isinstance(affected_elements, list):
                for ae in affected_elements:
                    ae_str = str(ae)
                    for match in re.findall(r'M-\d{3}', ae_str):
                        p4_module_refs.add(match)
                    for match in re.findall(r'DF-\d{3}', ae_str):
                        p4_dataflow_refs.add(match)

            # Extract DF-xxx patterns from description or location
            description = gap.get("description", "")
            for match in re.findall(r'DF-\d{3}', str(description) + str(location)):
                p4_dataflow_refs.add(match)

        # Credit explicit positive module/dataflow assessments from design_matrix and coverage_verification (never unassessed/NA entries!)
        dm = p4_blocks.get("design_matrix")
        if isinstance(dm, dict):
            for dom_entry in dm.values():
                if _p4_entry_assessment_state(dom_entry) != "assessed":
                    continue
                for field_name in ("module_refs", "modules", "assessed_modules", "covered_modules"):
                    val = dom_entry.get(field_name)
                    if isinstance(val, list):
                        for item in val:
                            p4_module_refs.update(re.findall(r'M-\d{3}', str(item)))
                    elif isinstance(val, str):
                        p4_module_refs.update(re.findall(r'M-\d{3}', val))
                for field_name in ("dataflow_refs", "data_flows", "assessed_flows", "covered_flows"):
                    val = dom_entry.get(field_name)
                    if isinstance(val, list):
                        for item in val:
                            p4_dataflow_refs.update(re.findall(r'DF-\d{3}', str(item)))
                    elif isinstance(val, str):
                        p4_dataflow_refs.update(re.findall(r'DF-\d{3}', val))

        unassessed_mods: Set[str] = set()
        unassessed_flows: Set[str] = set()
        cov_verif = p4_blocks.get("coverage_verification")
        if isinstance(cov_verif, dict):
            p1_mod_cov = cov_verif.get("p1_modules")
            if isinstance(p1_mod_cov, dict):
                unassessed_mods.update(
                    m for item in (p1_mod_cov.get("unassessed_modules") or [])
                    for m in re.findall(r'M-\d{3}', str(item))
                )
                for key_ok in ("assessed_modules", "covered_modules"):
                    for item in (p1_mod_cov.get(key_ok) or []):
                        p4_module_refs.update(re.findall(r'M-\d{3}', str(item)))
                if (
                    p1_mod_cov.get("coverage_percentage") == 100
                    and not unassessed_mods
                    and p1_mod_cov.get("modules_assessed") == len(p1_module_ids)
                ):
                    p4_module_refs.update(p1_module_ids)

            p2_flow_cov = cov_verif.get("p2_flows")
            if isinstance(p2_flow_cov, dict):
                unassessed_flows.update(
                    m for item in (p2_flow_cov.get("unassessed_flows") or [])
                    for m in re.findall(r'DF-\d{3}', str(item))
                )
                for key_ok in ("assessed_flows", "covered_flows"):
                    for item in (p2_flow_cov.get(key_ok) or []):
                        p4_dataflow_refs.update(re.findall(r'DF-\d{3}', str(item)))
                if (
                    p2_flow_cov.get("coverage_percentage") == 100
                    and not unassessed_flows
                    and p2_flow_cov.get("flows_assessed") == len(p2_dataflow_ids)
                ):
                    p4_dataflow_refs.update(p2_dataflow_ids)

        # Also read documented domain_coverage_verification.{core_domains,extended_domains}.domain_status.*.coverage_detail
        # M07: Never credit references from entries marked assessed: false (or UNASSESSED status).
        dom_cov = p4_blocks.get("domain_coverage_verification")
        if isinstance(dom_cov, dict):
            for group_key in ("core_domains", "extended_domains"):
                group_block = dom_cov.get(group_key)
                if not isinstance(group_block, dict):
                    continue
                dom_status = group_block.get("domain_status")
                if not isinstance(dom_status, dict):
                    continue
                for dom_name, dom_entry in dom_status.items():
                    if not isinstance(dom_entry, dict):
                        continue
                    dom_st = _p4_entry_assessment_state(dom_entry)
                    if dom_st == "na":
                        continue
                    if dom_st == "unassessed":
                        has_own_decision = ("assessed" in dom_entry) or ("rating" in dom_entry) or ("status" in dom_entry)
                        dm_entry = dm.get(dom_name) if isinstance(dm, dict) else None
                        if has_own_decision or _p4_entry_assessment_state(dm_entry) != "assessed":
                            continue
                    cov_det = dom_entry.get("coverage_detail")
                    if not isinstance(cov_det, dict):
                        continue
                    for item in (cov_det.get("module_refs") or []):
                        p4_module_refs.update(re.findall(r'M-\d{3}', str(item)))
                    for item in (cov_det.get("flow_refs") or cov_det.get("dataflow_refs") or []):
                        p4_dataflow_refs.update(re.findall(r'DF-\d{3}', str(item)))

        # Apply explicit unassessed exclusions AFTER accumulating all domain coverage blocks (M07)
        p4_module_refs.difference_update(unassessed_mods)
        p4_dataflow_refs.difference_update(unassessed_flows)

        # Calculate module coverage
        covered_modules = p1_module_ids.intersection(p4_module_refs)
        uncovered_modules = p1_module_ids - p4_module_refs
        module_coverage_pct = (
            len(covered_modules) / len(p1_module_ids) * 100
            if p1_module_ids else 100.0
        )

        result["p1_module_coverage"] = {
            "total_modules": len(p1_module_ids),
            "modules_in_p4": len(covered_modules),
            "coverage_percentage": round(module_coverage_pct, 2),
            "status": "PASS" if module_coverage_pct >= 100 else "FAIL",
        }
        result["uncovered_modules"] = sorted(list(uncovered_modules))

        # Calculate dataflow coverage
        covered_dataflows = p2_dataflow_ids.intersection(p4_dataflow_refs)
        uncovered_dataflows = p2_dataflow_ids - p4_dataflow_refs
        dataflow_coverage_pct = (
            len(covered_dataflows) / len(p2_dataflow_ids) * 100
            if p2_dataflow_ids else 100.0
        )

        result["p2_dataflow_coverage"] = {
            "total_dataflows": len(p2_dataflow_ids),
            "dataflows_in_p4": len(covered_dataflows),
            "coverage_percentage": round(dataflow_coverage_pct, 2),
            "status": "PASS" if dataflow_coverage_pct >= 100 else "FAIL",
        }
        result["uncovered_dataflows"] = sorted(list(uncovered_dataflows))

        # Overall coverage
        overall_pct = (module_coverage_pct + dataflow_coverage_pct) / 2
        result["overall_coverage_percentage"] = round(overall_pct, 2)

        # Determine status
        if uncovered_modules:
            result["blockers"].append(
                f"{len(uncovered_modules)} P1 modules not covered in P4"
            )
        if uncovered_dataflows:
            result["warnings"].append(
                f"{len(uncovered_dataflows)} P2 data flows not covered in P4"
            )

        if result["blockers"]:
            result["status"] = "FAIL"
        elif result["warnings"]:
            result["status"] = "WARN"
        else:
            result["status"] = "PASS"

        result["checked_at"] = datetime.now().isoformat()

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["status"] = "ERROR"
        result["error"] = str(e)

    return result


def verify_p5_element_coverage(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Verify P5 STRIDE analysis coverage of ALL P2 DFD elements.

    Formula: ∀ element ∈ P2 → ∃ T-xxx ∈ P5 : STRIDE_covers(element)

    Each DFD element type has applicable STRIDE categories:
    - Process: S, T, R, I, D, E (all six)
    - DataStore: T, R, I, D
    - DataFlow: T, I, D
    - ExternalInteractor (as source): S, R

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with verification status, element coverage, and STRIDE completeness
    """
    result = {
        "verification": "p5_element_coverage",
        "status": "UNKNOWN",
        "element_coverage": {
            "processes": {},
            "data_stores": {},
            "data_flows": {},
            "external_interactors": {},
        },
        "stride_completeness": 0.0,
        "overall_coverage_percentage": 0.0,
        "uncovered_elements": [],
        "partial_stride_elements": [],
        "blockers": [],
        "warnings": [],
    }

    # STRIDE applicability matrix per element type (STRIDE per Interaction)
    STRIDE_APPLICABILITY = {
        "Process": ["S", "T", "R", "I", "D", "E"],
        "DataStore": ["T", "R", "I", "D"],
        "DataFlow": ["T", "I", "D"],
        "ExternalInteractor": ["S", "R"],
    }

    try:
        # Load P2 and P5 data
        p2_data = load_phase_data(2, project_root, session_id)
        p5_data = load_phase_data(5, project_root, session_id)

        if not p2_data:
            result["status"] = "ERROR"
            result["blockers"].append("P2 data not found")
            return result

        if not p5_data:
            result["status"] = "ERROR"
            result["blockers"].append("P5 data not found")
            return result

        # Extract P2 DFD elements by type
        p2_blocks = _unwrap_blocks(p2_data)
        dfd_elements = p2_blocks.get("dfd_elements", {})
        elements = dfd_elements.get("elements", []) if isinstance(dfd_elements, dict) else []

        # Categorize elements by type
        elements_by_type = {
            "Process": [],
            "DataStore": [],
            "DataFlow": [],
            "ExternalInteractor": [],
        }

        if isinstance(elements, list):
            for elem in elements:
                if isinstance(elem, dict):
                    elem_type = elem.get("type", "unknown")
                    elem_id = elem.get("id", "")
                    if elem_type in elements_by_type and elem_id and elem_id not in elements_by_type[elem_type]:
                        elements_by_type[elem_type].append(elem_id)

        # Also support category-keyed dfd_elements dicts (external_interactors, processes, data_stores, data_flows)
        if isinstance(dfd_elements, dict):
            cat_map = {
                "processes": "Process",
                "data_stores": "DataStore",
                "data_flows": "DataFlow",
                "external_interactors": "ExternalInteractor",
            }
            for cat_key, target_type in cat_map.items():
                cat_items = dfd_elements.get(cat_key, [])
                if isinstance(cat_items, dict):
                    cat_items = list(cat_items.values())
                if isinstance(cat_items, list):
                    for item in cat_items:
                        if isinstance(item, dict):
                            eid = item.get("id", "")
                            if eid and eid not in elements_by_type[target_type]:
                                elements_by_type[target_type].append(eid)

        # Also check data_flows block for additional DF-xxx IDs
        data_flows_block = p2_blocks.get("data_flows", {})
        flows = data_flows_block if isinstance(data_flows_block, list) else data_flows_block.get("flows", [])
        if isinstance(flows, list):
            for flow in flows:
                if isinstance(flow, dict):
                    df_id = flow.get("id", "")
                    if df_id and df_id not in elements_by_type["DataFlow"]:
                        elements_by_type["DataFlow"].append(df_id)

        # Extract P5 threats and map to elements
        p5_blocks = _unwrap_blocks(p5_data)
        threat_inventory = p5_blocks.get("threat_inventory", {})
        threats = threat_inventory if isinstance(threat_inventory, list) else threat_inventory.get("threats", [])
        if isinstance(threats, dict):
            threats = list(threats.values())

        # Build element → STRIDE coverage map
        # Threat ID format: T-{STRIDE}-{ElementType}-{ElementSeq}-{ThreatSeq}
        # e.g., T-S-P-001-001 = Spoofing threat for Process P-001
        element_stride_coverage = {}  # elem_id → set of STRIDE letters covered

        for threat in threats:
            if not isinstance(threat, dict):
                continue

            threat_id = threat.get("id", "") or threat.get("threat_id", "")
            target_element = threat.get("target_element", "") or threat.get("element_id", "")

            # Parse threat ID to extract STRIDE category and element reference
            # Format: T-{S}-{ElementType}-{Seq}-{Seq} or T-{S}-{ElementID}-{Seq}
            if threat_id and threat_id.startswith("T-"):
                parts = threat_id.split("-")
                if len(parts) >= 3:
                    stride_letter = parts[1]
                    if stride_letter in STRIDE_CATEGORIES:
                        # Try to extract element ID from threat ID or target_element
                        elem_id = target_element or _extract_threat_element_id(threat_id)

                        if elem_id:
                            if elem_id not in element_stride_coverage:
                                element_stride_coverage[elem_id] = set()
                            element_stride_coverage[elem_id].add(stride_letter)

            # Also check element_refs or target fields
            element_refs = threat.get("element_refs", [])
            if isinstance(element_refs, list):
                for ref in element_refs:
                    if ref and threat_id.startswith("T-") and len(threat_id.split("-")) >= 2:
                        stride_letter = threat_id.split("-")[1]
                        if stride_letter in STRIDE_CATEGORIES:
                            if ref not in element_stride_coverage:
                                element_stride_coverage[ref] = set()
                            element_stride_coverage[ref].add(stride_letter)

        # Calculate coverage per element type
        total_applicable_categories = 0
        total_covered_categories = 0
        uncovered_elements = []
        partial_stride_elements = []

        type_mapping = {
            "Process": ("processes", "P-"),
            "DataStore": ("data_stores", "DS-"),
            "DataFlow": ("data_flows", "DF-"),
            "ExternalInteractor": ("external_interactors", "EI-"),
        }

        for elem_type, (result_key, id_prefix) in type_mapping.items():
            type_elements = elements_by_type[elem_type]
            applicable_stride = set(STRIDE_APPLICABILITY.get(elem_type, []))
            elements_with_threats = 0
            stride_coverage_map = {}

            for elem_id in type_elements:
                covered_stride = element_stride_coverage.get(elem_id, set())

                # Exact-ID fallback only across hyphen/compact notation (e.g. P-001 <-> P001)
                if not covered_stride:
                    compact_elem = elem_id.replace("-", "")
                    for key, val in element_stride_coverage.items():
                        if key.replace("-", "") == compact_elem:
                            covered_stride = val
                            break

                stride_coverage_map[elem_id] = {
                    s: (s in covered_stride) for s in STRIDE_CATEGORIES
                }

                applicable_for_elem = applicable_stride.intersection(set(STRIDE_CATEGORIES))
                covered_for_elem = covered_stride.intersection(applicable_for_elem)

                total_applicable_categories += len(applicable_for_elem)
                total_covered_categories += len(covered_for_elem)

                if covered_stride:
                    elements_with_threats += 1
                    if covered_for_elem != applicable_for_elem:
                        missing = applicable_for_elem - covered_for_elem
                        partial_stride_elements.append({
                            "element_id": elem_id,
                            "type": elem_type,
                            "missing_stride": sorted(list(missing)),
                        })
                else:
                    uncovered_elements.append({
                        "element_id": elem_id,
                        "type": elem_type,
                        "applicable_stride": sorted(list(applicable_stride)),
                    })

            coverage_pct = (
                elements_with_threats / len(type_elements) * 100
                if type_elements else 100.0
            )

            result["element_coverage"][result_key] = {
                "total_from_p2": len(type_elements),
                "elements_with_threats": elements_with_threats,
                "coverage_percentage": round(coverage_pct, 2),
                "uncovered_elements": [e for e in uncovered_elements if e["type"] == elem_type],
                "stride_coverage": stride_coverage_map,
            }

        # Calculate STRIDE completeness
        stride_completeness = (
            total_covered_categories / total_applicable_categories
            if total_applicable_categories else 1.0
        )
        result["stride_completeness"] = round(stride_completeness, 4)

        # Overall coverage percentage
        total_elements = sum(len(elements_by_type[t]) for t in elements_by_type)
        covered_elements = total_elements - len(uncovered_elements)
        overall_coverage = (
            covered_elements / total_elements * 100 if total_elements else 100.0
        )
        result["overall_coverage_percentage"] = round(overall_coverage, 2)

        result["uncovered_elements"] = uncovered_elements
        result["partial_stride_elements"] = partial_stride_elements

        # Determine status
        if uncovered_elements:
            result["blockers"].append(
                f"{len(uncovered_elements)} P2 elements have no STRIDE threats"
            )
        if partial_stride_elements:
            result["warnings"].append(
                f"{len(partial_stride_elements)} elements have incomplete STRIDE coverage"
            )

        if result["blockers"]:
            result["status"] = "FAIL"
        elif result["warnings"]:
            result["status"] = "WARN"
        else:
            result["status"] = "PASS"

        result["checked_at"] = datetime.now().isoformat()

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["status"] = "ERROR"
        result["error"] = str(e)

    return result


def verify_p6_findings_coverage(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Verify P6 Risk Validation coverage of ALL P1-P5 findings.

    Formula: ∀ finding ∈ P1-P5 → ∃ ref ∈ P6
    Count Conservation: P5.total = P6.verified + P6.theoretical + P6.pending + P6.excluded

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with verification status, findings coverage, and count conservation check
    """
    result = {
        "verification": "p6_findings_coverage",
        "status": "UNKNOWN",
        "p1_findings_coverage": {},
        "p2_findings_coverage": {},
        "p3_findings_coverage": {},
        "p4_gaps_coverage": {},
        "p5_threats_coverage": {},
        "count_conservation": {},
        "overall_coverage_percentage": 0.0,
        "excluded_findings": [],
        "blockers": [],
        "warnings": [],
    }

    try:
        # Load all phase data
        p1_data = load_phase_data(1, project_root, session_id)
        p2_data = load_phase_data(2, project_root, session_id)
        p3_data = load_phase_data(3, project_root, session_id)
        p4_data = load_phase_data(4, project_root, session_id)
        p5_data = load_phase_data(5, project_root, session_id)
        p6_data = load_phase_data(6, project_root, session_id)

        if not p6_data:
            result["status"] = "ERROR"
            result["blockers"].append("P6 data not found")
            return result

        # Extract P6 validated risks and their references
        p6_blocks = _unwrap_blocks(p6_data)
        validated_risks = p6_blocks.get("validated_risks", {})
        # Primary key: risk_details; fallback: risks (for compatibility)
        risks = validated_risks.get("risk_details", [])
        if not risks:
            risks = validated_risks.get("risks", [])
        if isinstance(risks, dict):
            risks = list(risks.values())

        # Collect all references from P6 VRs
        p6_gap_refs = set()
        p6_threat_refs = set()
        p6_finding_refs = set()  # General finding refs (F-Px-xxx)
        p6_element_refs = set()

        def _extract_ref_strs(raw_refs, vr_id_label: str, field_name: str) -> Set[str]:
            out: Set[str] = set()
            items = [raw_refs] if isinstance(raw_refs, str) else (raw_refs if isinstance(raw_refs, list) else ([] if raw_refs is None else [raw_refs]))
            for it in items:
                if isinstance(it, str):
                    s = it.strip()
                    if s:
                        out.add(s)
                elif isinstance(it, dict):
                    s = str(it.get("id") or it.get("threat_id") or it.get("gap_id") or it.get("finding_id") or "").strip()
                    if s:
                        out.add(s)
                    else:
                        result["blockers"].append(f"Malformed {field_name} dict entry in {vr_id_label}: missing ID")
                else:
                    result["blockers"].append(f"Malformed {field_name} entry in {vr_id_label}: unsupported {type(it).__name__}")
            return out

        for risk in risks:
            if not isinstance(risk, dict):
                continue
            vr_label = str(risk.get("id") or risk.get("vr_id") or "VR")

            # Threat references
            p6_threat_refs.update(_extract_ref_strs(risk.get("threat_refs", risk.get("threats", [])), vr_label, "threat_refs"))

            # Gap references
            p6_gap_refs.update(_extract_ref_strs(risk.get("gap_refs", risk.get("gaps", [])), vr_label, "gap_refs"))

            # Finding references
            p6_finding_refs.update(_extract_ref_strs(risk.get("finding_refs", risk.get("findings", [])), vr_label, "finding_refs"))

            # Element references
            p6_element_refs.update(_extract_ref_strs(risk.get("element_refs", []), vr_label, "element_refs"))

        # Extract excluded findings across all keys (union of excluded_threats, excluded_findings, threat_disposition.excluded)
        excluded_threats, excluded_ids, excluded_items = extract_excluded_sets_from_p6(validated_risks)
        result["excluded_findings"].extend(excluded_items)
        p6_threat_refs.update(excluded_threats)

        # Check P1-P3 architectural/dataflow/boundary findings coverage (F-P1-*, F-P2-*, F-P3-*)
        def _extract_phase_finding_ids(phase_obj: Optional[Dict], prefix: str, block_names: Tuple[str, ...]) -> Set[str]:
            found_ids: Set[str] = set()
            if not phase_obj:
                return found_ids
            blks = _unwrap_blocks(phase_obj)
            for bname in block_names:
                bval = blks.get(bname)
                candidates = []
                if isinstance(bval, list):
                    candidates = bval
                elif isinstance(bval, dict):
                    candidates = bval.get("findings", [])
                    if isinstance(candidates, dict):
                        candidates = list(candidates.values())
                if isinstance(candidates, list):
                    for item in candidates:
                        if isinstance(item, dict):
                            fid = str(item.get("id", item.get("finding_id", "")) or "").strip()
                            if fid.startswith(prefix):
                                found_ids.add(fid)
                        elif isinstance(item, str) and item.strip().startswith(prefix):
                            found_ids.add(item.strip())
            return found_ids

        for p_num, p_obj, cov_key, bnames in (
            (1, p1_data, "p1_findings_coverage", ("architecture_findings", "findings", "security_findings")),
            (2, p2_data, "p2_findings_coverage", ("dataflow_findings", "architecture_findings", "findings", "security_findings")),
            (3, p3_data, "p3_findings_coverage", ("boundary_findings", "architecture_findings", "findings", "security_findings")),
        ):
            if p_obj:
                expected_fids = _extract_phase_finding_ids(p_obj, f"F-P{p_num}-", bnames)
                covered_fids = expected_fids.intersection(p6_finding_refs | excluded_ids)
                uncovered_fids = sorted(expected_fids - covered_fids)
                f_pct = len(covered_fids) / len(expected_fids) * 100 if expected_fids else 100.0
                result[cov_key] = {
                    "total_findings": len(expected_fids),
                    "findings_in_vr_refs": len(expected_fids.intersection(p6_finding_refs)),
                    "findings_excluded": len(expected_fids.intersection(excluded_ids)),
                    "coverage_percentage": round(f_pct, 2),
                    "uncovered_findings": uncovered_fids,
                    "status": "PASS" if f_pct >= 100 else "FAIL",
                }
                if uncovered_fids:
                    result["blockers"].append(
                        f"Uncovered P{p_num} findings ({len(uncovered_fids)}): {uncovered_fids[:10]}"
                    )

        # Check P4 gap coverage
        if p4_data:
            p4_blocks = _unwrap_blocks(p4_data)
            security_gaps = p4_blocks.get("security_gaps", {})
            gaps = security_gaps if isinstance(security_gaps, list) else security_gaps.get("gaps", [])
            if isinstance(gaps, dict):
                gaps = list(gaps.values())

            p4_gap_ids = set()
            for gap in gaps:
                if isinstance(gap, dict):
                    gap_id = gap.get("id", "")
                    if gap_id:
                        p4_gap_ids.add(gap_id)

            # Aggregate GAP-* from both explicit gap_refs and finding_refs (F-12, AR-102)
            finding_gap_refs = {str(r) for r in p6_finding_refs if str(r).startswith("GAP-")}
            all_p6_gap_refs = p6_gap_refs | finding_gap_refs
            covered_gaps = p4_gap_ids.intersection(all_p6_gap_refs.union(excluded_ids))
            uncovered_gaps = p4_gap_ids - all_p6_gap_refs - excluded_ids
            gap_coverage_pct = (
                len(covered_gaps) / len(p4_gap_ids) * 100 if p4_gap_ids else 100.0
            )

            result["p4_gaps_coverage"] = {
                "total_gaps": len(p4_gap_ids),
                "gaps_in_vr_refs": len(p4_gap_ids.intersection(all_p6_gap_refs)),
                "gaps_excluded": len(p4_gap_ids.intersection(excluded_ids)),
                "coverage_percentage": round(gap_coverage_pct, 2),
                "uncovered_gaps": sorted(list(uncovered_gaps)),
                "status": "PASS" if gap_coverage_pct >= 100 else "FAIL",
            }
            if uncovered_gaps:
                result["blockers"].append(
                    f"Uncovered P4 security gaps ({len(uncovered_gaps)}): {sorted(list(uncovered_gaps))[:10]}"
                )

        # Check P5 threat coverage (with count conservation)
        if p5_data:
            p5_total, p5_threats = extract_threat_ids_from_phase_data(p5_data)

            # Get deduplicated threat_ref sets by status from P6 (disjoint priority: verified > theoretical > pending > excluded)
            verified_threats = set()
            theoretical_threats = set()
            pending_threats = set()

            for risk in risks:
                if isinstance(risk, dict):
                    # Support both top-level and nested validation status (legacy fallback to pending if omitted)
                    status = risk.get("validation_status", "")
                    if not status:
                        validation = risk.get("validation", {})
                        if isinstance(validation, dict):
                            status = validation.get("status", "")
                    status = status.lower() if status else "pending"

                    ref_set = _extract_ref_strs(
                        risk.get("threat_refs") or risk.get("threat_ref") or risk.get("source_threats", []),
                        str(risk.get("id") or risk.get("vr_id") or "VR"),
                        "threat_refs",
                    )

                    if status in ["verified", "confirmed", "exploitable"]:
                        verified_threats.update(ref_set)
                    elif status in ["theoretical", "potential", "possible"]:
                        theoretical_threats.update(ref_set)
                    else:
                        pending_threats.update(ref_set)

            # Check active & excluded intersection BEFORE subtraction (F-12, AR-102)
            active_threats = verified_threats | theoretical_threats | pending_threats
            active_excluded_overlap = sorted(active_threats & excluded_threats)

            theoretical_only = theoretical_threats - verified_threats
            pending_only = pending_threats - verified_threats - theoretical_only
            excluded_only = excluded_threats - verified_threats - theoretical_only - pending_only

            verified_count = len(verified_threats)
            theoretical_count = len(theoretical_only)
            pending_count = len(pending_only)
            excluded_threat_count = len(excluded_only)

            p5_set = set(p5_threats)
            accounted_set = verified_threats | theoretical_only | pending_only | excluded_only
            missing_threats = sorted(p5_set - accounted_set)
            unknown_threats = sorted(accounted_set - p5_set)
            total_accounted = len(accounted_set)
            conservation_check = (
                not active_excluded_overlap
                and (accounted_set == p5_set)
                and (total_accounted == p5_total)
            )

            result["p5_threats_coverage"] = {
                "total_threats": p5_total,
                "verified": verified_count,
                "theoretical": theoretical_count,
                "pending": pending_count,
                "excluded": excluded_threat_count,
                "p6_excluded": len(excluded_threats),
                "active_excluded_overlap": active_excluded_overlap,
                "total_accounted": total_accounted,
                "missing_threats": missing_threats,
                "unknown_threats": unknown_threats,
                "conservation_formula": f"{verified_count} + {theoretical_count} + {pending_count} + {excluded_threat_count} = {total_accounted}",
                "conservation_check": conservation_check,
                "coverage_percentage": round(len(p6_threat_refs & p5_set if p5_set else p6_threat_refs) / p5_total * 100 if p5_total else 100.0, 2),
                "status": "PASS" if conservation_check else "FAIL",
            }

            result["count_conservation"] = {
                "p5_total": p5_total,
                "p6_accounted": total_accounted,
                "formula_valid": conservation_check,
                "active_excluded_overlap": active_excluded_overlap,
                "delta": total_accounted - p5_total,
                "missing_threats": missing_threats,
                "unknown_threats": unknown_threats,
            }

            if active_excluded_overlap:
                result["blockers"].append(
                    f"Active/excluded disposition conflict ({len(active_excluded_overlap)}): {active_excluded_overlap[:10]}"
                )
            if not conservation_check and not active_excluded_overlap:
                result["blockers"].append(
                    f"Count conservation failed: P5={p5_total}, accounted={total_accounted}, missing={len(missing_threats)}, unknown={len(unknown_threats)}"
                )

        # Calculate overall coverage across all populated P1-P5 buckets
        coverage_values = []
        for key in ("p1_findings_coverage", "p2_findings_coverage", "p3_findings_coverage"):
            if key in result and isinstance(result[key], dict) and result[key].get("total_findings", 0) > 0:
                coverage_values.append(result[key].get("coverage_percentage", 0))
        for key in ["p4_gaps_coverage", "p5_threats_coverage"]:
            if key in result and isinstance(result[key], dict):
                pct = result[key].get("coverage_percentage", 0)
                coverage_values.append(pct)

        overall_pct = sum(coverage_values) / len(coverage_values) if coverage_values else 0
        result["overall_coverage_percentage"] = round(overall_pct, 2)

        # Determine status
        if result["blockers"]:
            result["status"] = "FAIL"
        elif result["warnings"]:
            result["status"] = "WARN"
        else:
            result["status"] = "PASS"

        result["checked_at"] = datetime.now().isoformat()

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["status"] = "ERROR"
        result["error"] = str(e)

    return result


def verify_p8_attack_coverage(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Verify P8 Penetration Test Plan coverage of P6 attack paths and chains.

    Formula: ∀ AP-xxx ∈ P6 → ∃ TC-xxx ∈ P8 : tests(AP-xxx)
             ∀ AC-xxx ∈ P6 → ∃ scenario ∈ P8 : covers(AC-xxx)

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with verification status, attack path coverage, and test case mapping
    """
    result = {
        "verification": "p8_attack_coverage",
        "status": "UNKNOWN",
        "attack_paths": {
            "total_from_p6": 0,
            "paths_with_test_cases": 0,
            "coverage_percentage": 0.0,
            "path_test_mapping": {},
            "uncovered_paths": [],
            "deferred_paths": [],
        },
        "attack_chains": {
            "total_from_p6": 0,
            "chains_with_scenarios": 0,
            "coverage_percentage": 0.0,
            "chain_scenario_mapping": {},
            "uncovered_chains": [],
        },
        "validated_risks": {
            "total_from_p6": 0,
            "risks_with_tests": 0,
            "coverage_percentage": 0.0,
            "risk_test_mapping": {},
        },
        "overall_coverage_percentage": 0.0,
        "blockers": [],
        "warnings": [],
    }

    try:
        # Load P6 and P8 data
        p6_data = load_phase_data(6, project_root, session_id)
        p8_data = load_phase_data(8, project_root, session_id)

        if not p6_data:
            result["status"] = "ERROR"
            result["blockers"].append("P6 data not found")
            return result

        if not p8_data:
            result["status"] = "ERROR"
            result["blockers"].append("P8 data not found")
            return result

        # Extract P6 attack paths
        p6_blocks = _unwrap_blocks(p6_data)
        attack_paths_block = p6_blocks.get("attack_paths", {})
        attack_paths = attack_paths_block if isinstance(attack_paths_block, list) else attack_paths_block.get("paths", [])
        if isinstance(attack_paths, dict):
            attack_paths = list(attack_paths.values())

        p6_attack_path_ids = set()
        for path in attack_paths:
            if isinstance(path, dict):
                path_id = path.get("id", path.get("path_id", ""))
                if path_id:
                    p6_attack_path_ids.add(path_id)

        # Extract P6 attack chains
        attack_chains_block = p6_blocks.get("attack_chains", {})
        attack_chains = attack_chains_block if isinstance(attack_chains_block, list) else attack_chains_block.get("chains", [])
        if isinstance(attack_chains, dict):
            attack_chains = list(attack_chains.values())

        p6_attack_chain_ids = set()
        for chain in attack_chains:
            if isinstance(chain, dict):
                chain_id = chain.get("id", chain.get("chain_id", ""))
                if chain_id:
                    p6_attack_chain_ids.add(chain_id)

        # Extract P6 validated risks (for VR → TC mapping)
        validated_risks = p6_blocks.get("validated_risks", {})
        risks = validated_risks.get("risk_details", validated_risks.get("risks", [])) if isinstance(validated_risks, dict) else validated_risks
        if isinstance(risks, dict):
            risks = list(risks.values())

        p6_vr_ids = set()
        high_critical_vr_ids = set()
        for risk in risks:
            if isinstance(risk, dict):
                vr_id = risk.get("id") or risk.get("vr_id") or risk.get("risk_id", "")
                if vr_id:
                    p6_vr_ids.add(vr_id)
                    sev = str(
                        risk.get("severity")
                        or risk.get("risk_level")
                        or risk.get("cvss_severity")
                        or ""
                    ).strip().upper()
                    prio = str(risk.get("priority", "") or "").strip().upper()
                    if sev in ("CRITICAL", "HIGH") or prio in ("P0", "P1"):
                        high_critical_vr_ids.add(vr_id)

        # Extract P8 test cases and their attack path mappings
        p8_blocks = _unwrap_blocks(p8_data)

        # Support both shipped attack_path_coverage and penetration_test_plan blocks
        test_plan = p8_blocks.get("attack_path_coverage") or p8_blocks.get("penetration_test_plan") or p8_blocks.get("test_cases") or {}
        if isinstance(test_plan, dict) and isinstance(p8_blocks.get("penetration_test_plan"), dict):
            if test_plan is p8_blocks.get("attack_path_coverage") and "test_cases" not in test_plan:
                test_plan = {**p8_blocks["penetration_test_plan"], **test_plan}

        test_cases = test_plan if isinstance(test_plan, list) else test_plan.get("test_cases", [])
        if isinstance(test_cases, dict):
            test_cases = list(test_cases.values())

        # Build mappings
        path_test_mapping = {}  # AP-xxx → [TC-xxx, ...]
        chain_scenario_mapping = {}  # AC-xxx → scenario description
        vr_test_mapping = {}  # VR-xxx → [TC-xxx, ...]
        deferred_paths = []
        deferred_path_ids = set()

        for tc in test_cases:
            if not isinstance(tc, dict):
                continue

            tc_id = str(tc.get("id") or tc.get("test_case_id") or "").strip()
            # H11: Require non-empty test-case identifier; reference-only empty records do not grant coverage
            if not tc_id:
                continue

            # Map to attack paths
            attack_path_refs = tc.get("attack_path") or tc.get("attack_path_refs") or tc.get("target_ref") or []
            if isinstance(attack_path_refs, str):
                attack_path_refs = [attack_path_refs]
            for ap_ref in attack_path_refs:
                if ap_ref:
                    path_test_mapping.setdefault(ap_ref, []).append(tc_id)

            # Map to risks
            risk_refs = tc.get("risk") or tc.get("risk_ref") or tc.get("risk_refs") or tc.get("vr_refs") or []
            if isinstance(risk_refs, str):
                risk_refs = [risk_refs]
            for vr_ref in risk_refs:
                if vr_ref:
                    vr_test_mapping.setdefault(vr_ref, []).append(tc_id)

        # Check for deferred paths in P8
        deferred_section = test_plan.get("deferred_paths", []) if isinstance(test_plan, dict) else []
        if isinstance(deferred_section, list):
            for item in deferred_section:
                if isinstance(item, dict):
                    path_id = item.get("path_id", "")
                    reason = item.get("reason", "")
                    if path_id and isinstance(reason, str) and reason.strip():
                        deferred_paths.append(item)
                        deferred_path_ids.add(path_id)
                        path_test_mapping.setdefault(path_id, ["DEFERRED"])

        # Read nested mappings in test_plan AND shipped attack_paths / attack_chains / validated_risks subsections
        if isinstance(test_plan, dict):
            nested_ap = test_plan.get("attack_paths") if isinstance(test_plan.get("attack_paths"), dict) else {}
            ap_map = test_plan.get("attack_path_mapping") or nested_ap.get("path_test_mapping") or {}
            if isinstance(ap_map, dict):
                for ap_id, tcs in ap_map.items():
                    if ap_id and tcs:
                        path_test_mapping.setdefault(ap_id, [])
                        if isinstance(tcs, list):
                            path_test_mapping[ap_id].extend([str(t) for t in tcs if t])
                        elif isinstance(tcs, str):
                            path_test_mapping[ap_id].append(tcs)
            elif isinstance(ap_map, list):
                for item in ap_map:
                    if isinstance(item, dict):
                        ap_id = item.get("path_id") or item.get("attack_path", "")
                        tcs = item.get("test_cases") or item.get("tc_ids") or []
                        if ap_id and tcs:
                            path_test_mapping.setdefault(ap_id, []).extend(tcs if isinstance(tcs, list) else [tcs])

            nested_deferred = nested_ap.get("deferred_paths", []) if isinstance(nested_ap, dict) else []
            if isinstance(nested_deferred, list):
                for item in nested_deferred:
                    if isinstance(item, dict):
                        path_id = item.get("path_id", "")
                        reason = item.get("reason", "")
                        if path_id and isinstance(reason, str) and reason.strip():
                            deferred_paths.append(item)
                            deferred_path_ids.add(path_id)
                            path_test_mapping.setdefault(path_id, ["DEFERRED"])

            nested_vr = test_plan.get("validated_risks") if isinstance(test_plan.get("validated_risks"), dict) else {}
            vr_map = test_plan.get("risk_test_mapping") or nested_vr.get("risk_test_mapping") or {}
            if isinstance(vr_map, dict):
                for vr_id, tcs in vr_map.items():
                    if vr_id and tcs:
                        vr_test_mapping.setdefault(vr_id, []).extend(tcs if isinstance(tcs, list) else [tcs])

        # Check attack chain scenarios (support both top-level and shipped attack_chains.chain_scenario_mapping)
        nested_ac = test_plan.get("attack_chains") if isinstance(test_plan, dict) and isinstance(test_plan.get("attack_chains"), dict) else {}
        chain_scenarios = (
            (test_plan.get("attack_chain_scenarios") or test_plan.get("scenarios") or test_plan.get("attack_chain_mapping") or nested_ac.get("chain_scenario_mapping") or [])
            if isinstance(test_plan, dict) else []
        )
        if isinstance(chain_scenarios, dict):
            for chain_id, desc in chain_scenarios.items():
                desc_text = desc.get("description", desc.get("scenario", "")) if isinstance(desc, dict) else desc
                if chain_id and isinstance(desc_text, str) and desc_text.strip():
                    chain_scenario_mapping[chain_id] = desc_text.strip()
        elif isinstance(chain_scenarios, list):
            for scenario in chain_scenarios:
                if isinstance(scenario, dict):
                    chain_id = scenario.get("chain_id", scenario.get("attack_chain", ""))
                    description = scenario.get("description", scenario.get("scenario", ""))
                    if chain_id and isinstance(description, str) and description.strip():
                        chain_scenario_mapping[chain_id] = description.strip()

        # Calculate attack path coverage (distinguish real test cases vs documented deferrals & reject empty lists)
        tested_path_ids = {
            ap_id for ap_id, tcs in path_test_mapping.items()
            if any(str(tc).strip() and str(tc).strip().upper() != "DEFERRED" for tc in (tcs or []))
        }
        covered_paths = tested_path_ids.intersection(p6_attack_path_ids)
        deferred_covered = (deferred_path_ids & p6_attack_path_ids) - covered_paths
        uncovered_paths = p6_attack_path_ids - covered_paths - deferred_covered
        path_coverage_pct = (
            len(covered_paths) / len(p6_attack_path_ids) * 100
            if p6_attack_path_ids else 100.0
        )

        result["attack_paths"] = {
            "total_from_p6": len(p6_attack_path_ids),
            "paths_with_test_cases": len(covered_paths),
            "coverage_percentage": round(path_coverage_pct, 2),
            "path_test_mapping": path_test_mapping,
            "uncovered_paths": sorted(list(uncovered_paths)),
            "deferred_paths": deferred_paths,
        }

        # Calculate attack chain coverage
        covered_chains = set(chain_scenario_mapping.keys()).intersection(p6_attack_chain_ids)
        uncovered_chains = p6_attack_chain_ids - set(chain_scenario_mapping.keys())
        chain_coverage_pct = (
            len(covered_chains) / len(p6_attack_chain_ids) * 100
            if p6_attack_chain_ids else 100.0
        )

        result["attack_chains"] = {
            "total_from_p6": len(p6_attack_chain_ids),
            "chains_with_scenarios": len(covered_chains),
            "coverage_percentage": round(chain_coverage_pct, 2),
            "chain_scenario_mapping": chain_scenario_mapping,
            "uncovered_chains": sorted(list(uncovered_chains)),
        }

        # Calculate VR coverage (reject empty VR->TC lists)
        tested_vr_ids = {
            vr_id for vr_id, tcs in vr_test_mapping.items()
            if any(str(tc).strip() and str(tc).strip().upper() != "DEFERRED" for tc in (tcs or []))
        }
        covered_vrs = tested_vr_ids.intersection(p6_vr_ids)
        vr_coverage_pct = (
            len(covered_vrs) / len(p6_vr_ids) * 100
            if p6_vr_ids else 100.0
        )

        result["validated_risks"] = {
            "total_from_p6": len(p6_vr_ids),
            "risks_with_tests": len(covered_vrs),
            "coverage_percentage": round(vr_coverage_pct, 2),
            "risk_test_mapping": vr_test_mapping,
        }

        # Overall coverage
        overall_pct = (path_coverage_pct + chain_coverage_pct + vr_coverage_pct) / 3
        result["overall_coverage_percentage"] = round(overall_pct, 2)

        # Determine status (P8-REPORT-GENERATION.md §Test Coverage Rules):
        # - Every non-deferred AP-xxx must have test coverage (deferred allowed with WARNING)
        # - Every AC-xxx must have a test scenario (BLOCKING)
        # - Every Critical/High VR-xxx must have test coverage (BLOCKING; Medium/Low = WARNING)
        if uncovered_paths:
            result["blockers"].append(
                f"{len(uncovered_paths)} non-deferred P6 attack paths have no test cases: {sorted(uncovered_paths)[:5]}"
            )
        if deferred_covered:
            result["warnings"].append(
                f"{len(deferred_covered)} P6 attack paths deferred ({round(path_coverage_pct, 1)}% tested)"
            )
        if uncovered_chains:
            result["blockers"].append(
                f"{len(uncovered_chains)} P6 attack chains have no test scenarios"
            )

        high_critical_untested = sorted(high_critical_vr_ids - covered_vrs)
        if high_critical_untested:
            result["blockers"].append(
                f"{len(high_critical_untested)} CRITICAL/HIGH P6 validated risks have no test cases: {high_critical_untested[:5]}"
            )
        other_vrs_untested = sorted(p6_vr_ids - covered_vrs - set(high_critical_untested))
        if other_vrs_untested:
            if not covered_vrs and p6_vr_ids and not high_critical_untested:
                result["blockers"].append(
                    f"0/{len(p6_vr_ids)} P6 validated risks have test cases"
                )
            else:
                result["warnings"].append(
                    f"{len(other_vrs_untested)} P6 validated risks have no test cases"
                )

        if result["blockers"]:
            result["status"] = "FAIL"
        elif result["warnings"]:
            result["status"] = "WARN"
        else:
            result["status"] = "PASS"

        result["checked_at"] = datetime.now().isoformat()

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["status"] = "ERROR"
        result["error"] = str(e)

    return result


def verify_all_coverage(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    Execute all coverage verification checks.

    Runs:
    - verify_p4_coverage (P4 covers P1 modules + P2 data flows)
    - verify_p5_element_coverage (P5 STRIDE covers P2 DFD elements)
    - verify_p6_findings_coverage (P6 covers P1-P5 findings)
    - verify_p8_attack_coverage (P8 pentest covers P6 attack paths)

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with all verification results and overall status
    """
    results = {
        "verification": "all_coverage",
        "overall_status": "UNKNOWN",
        "verifications": {},
        "summary": {
            "total_checks": 4,
            "passed": 0,
            "failed": 0,
            "warnings": 0,
            "errors": 0,
        },
        "blockers": [],
        "warnings": [],
    }

    # Run all verifications
    checks = [
        ("p4_coverage", verify_p4_coverage),
        ("p5_element_coverage", verify_p5_element_coverage),
        ("p6_findings_coverage", verify_p6_findings_coverage),
        ("p8_attack_coverage", verify_p8_attack_coverage),
    ]

    for check_name, check_func in checks:
        try:
            check_result = check_func(project_root, session_id)
            results["verifications"][check_name] = check_result

            status = check_result.get("status", "UNKNOWN")
            if status == "PASS":
                results["summary"]["passed"] += 1
            elif status == "FAIL":
                results["summary"]["failed"] += 1
                results["blockers"].extend(check_result.get("blockers", []))
            elif status == "WARN":
                results["summary"]["warnings"] += 1
                results["warnings"].extend(check_result.get("warnings", []))
            elif status == "ERROR":
                results["summary"]["errors"] += 1
                error = check_result.get("error", "Unknown error")
                results["blockers"].append(f"{check_name}: {error}")

        except Exception as e:
            results["verifications"][check_name] = {
                "status": "ERROR",
                "error": str(e),
            }
            results["summary"]["errors"] += 1
            results["blockers"].append(f"{check_name}: {str(e)}")

    # Determine overall status
    if results["summary"]["failed"] > 0 or results["summary"]["errors"] > 0:
        results["overall_status"] = "FAIL"
        results["message"] = (
            f"Coverage verification FAILED: {results['summary']['failed']} failed, "
            f"{results['summary']['errors']} errors"
        )
    elif results["summary"]["warnings"] > 0:
        results["overall_status"] = "WARN"
        results["message"] = (
            f"Coverage verification passed with {results['summary']['warnings']} warning(s)"
        )
    else:
        results["overall_status"] = "PASS"
        results["message"] = "All coverage verifications PASSED"

    results["checked_at"] = datetime.now().isoformat()

    return results


# ============================================================================
# Phase End Protocol
# ============================================================================

def _auto_detect_markdown_file(phase: int, project_root: str, session_id: Optional[str] = None) -> Optional[Path]:
    """
    Auto-detect the markdown file for a given phase.

    Search order:
    1. Session directory (if session_id provided or current session exists)
    2. Risk_Assessment_Report directory
    3. .phase_working directory (legacy)

    Args:
        phase: Phase number (1-8)
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Path to markdown file, or None if not found
    """
    report_dir = Path(project_root) / "Risk_Assessment_Report"

    # Phase file patterns to search
    phase_patterns = [
        f"P{phase}-*.md",
        f"p{phase}-*.md",
    ]

    # Phase-specific name patterns
    phase_name_patterns = {
        1: ["PROJECT-UNDERSTANDING", "PROJECT_UNDERSTANDING"],
        2: ["DFD-ANALYSIS", "DFD_ANALYSIS", "CALL-FLOW", "DATA-FLOW"],
        3: ["TRUST-BOUNDARY", "TRUST_BOUNDARY"],
        4: ["SECURITY-DESIGN", "SECURITY_DESIGN", "DESIGN-REVIEW"],
        5: ["STRIDE-THREATS", "STRIDE_THREATS", "STRIDE-ANALYSIS"],
        6: ["RISK-VALIDATION", "RISK_VALIDATION", "VALIDATED-RISKS"],
        7: ["MITIGATION", "MITIGATION-PLAN", "MITIGATION_PLAN"],
        8: ["REPORT", "ASSESSMENT-REPORT", "FINAL-REPORT"],
    }

    # Directories to search in priority order
    search_dirs = []
    try:
        phase_working = _safe_working_root(project_root)
    except ValueError:
        return None
    if report_dir.is_symlink():
        return None

    # 1. Session reports/ and session directory (strict containment against traversal/symlinks)
    resolved_session_dir = None
    if session_id:
        try:
            candidate = _safe_session_dir(project_root, session_id)
            if candidate.exists():
                resolved_session_dir = candidate
        except ValueError:
            return None
        if resolved_session_dir is None:
            return None
    else:
        resolved_session_dir = get_current_session_dir(project_root)

    if resolved_session_dir is not None:
        try:
            session_reports = _safe_subdir(resolved_session_dir, "reports")
            if session_reports.exists():
                search_dirs.append(session_reports)
        except ValueError:
            return None
        search_dirs.append(resolved_session_dir)

    # 2. Unqualified report directory / legacy working dir (only when no explicit session_id was requested)
    if not session_id:
        if report_dir.exists():
            search_dirs.append(report_dir)
        if phase_working.exists():
            search_dirs.append(phase_working)

    # Search for file
    for search_dir in search_dirs:
        # Try P{N}-*.md pattern first
        for pattern in phase_patterns:
            matches = [m for m in search_dir.glob(pattern) if not m.is_symlink()]
            if matches:
                # Return most recently modified
                return max(matches, key=lambda p: p.stat().st_mtime)

        # Try phase-specific name patterns
        name_patterns = phase_name_patterns.get(phase, [])
        for name_pattern in name_patterns:
            for f in search_dir.glob("*.md"):
                if f.is_symlink():
                    continue
                if name_pattern.upper() in f.name.upper():
                    return f

    return None


def _generate_phase_summary(phase: int, phase_data: Dict) -> Dict:
    """
    Generate a summary of phase data for handoff to next phase.

    Args:
        phase: Phase number
        phase_data: Extracted phase data

    Returns:
        Dict with summary information
    """
    if not phase_data:
        return {"error": "No phase data available"}

    blocks = _unwrap_blocks(phase_data)
    summary = {
        "phase": phase,
        "extracted_at": phase_data.get("extracted_at"),
        "block_count": len(blocks),
    }

    # Phase-specific summaries
    if phase == 1:
        # P1: Module and entry point counts
        modules = blocks.get("module_inventory", {})
        entry_points = blocks.get("entry_point_inventory", {})
        checklist = blocks.get("discovery_checklist", {})

        if isinstance(modules, dict):
            summary["modules"] = _count_items(modules.get("modules", modules))
        elif isinstance(modules, list):
            summary["modules"] = len(modules)

        ep_count = 0
        if isinstance(entry_points, dict):
            for key in ["api_entries", "ui_entries", "system_entries", "hidden_entries"]:
                items = entry_points.get(key, [])
                if isinstance(items, list):
                    ep_count += len(items)
        summary["entry_points"] = ep_count

        if isinstance(checklist, dict):
            checklist_summary = checklist.get("summary", {})
            summary["coverage"] = checklist_summary.get("coverage", "N/A")
            summary["discovery_complete"] = all(
                checklist.get("checklist", {}).get(ep_type, {}).get("scanned", False)
                for ep_type in ENTRY_POINT_TYPES
                if ep_type in checklist.get("checklist", {})
            )

    elif phase == 2:
        # P2: DFD elements and data flows
        dfd_elements = blocks.get("dfd_elements", {})
        data_flows = blocks.get("data_flows", {})

        if isinstance(dfd_elements, dict):
            elements = dfd_elements.get("elements", [])
            summary["dfd_elements"] = len(elements) if isinstance(elements, list) else _count_items(elements)

            # Count by type
            type_counts = {}
            if isinstance(elements, list):
                for elem in elements:
                    if isinstance(elem, dict):
                        elem_type = elem.get("type", "unknown")
                        type_counts[elem_type] = type_counts.get(elem_type, 0) + 1
            summary["elements_by_type"] = type_counts

        if isinstance(data_flows, dict):
            flows = data_flows.get("flows", [])
            summary["data_flows"] = len(flows) if isinstance(flows, list) else _count_items(flows)

            # L1 coverage
            l1_coverage = data_flows.get("l1_coverage", {})
            if l1_coverage:
                summary["l1_coverage"] = f"{l1_coverage.get('coverage_percentage', 0)}%"

    elif phase == 3:
        # P3: Trust boundaries
        # P3 typically outputs tables, not YAML blocks
        summary["note"] = "P3 outputs Markdown tables, not YAML blocks"
        for block_name, data in blocks.items():
            summary[block_name] = _count_items(data)

    elif phase == 4:
        # P4: Security design review
        # P4 typically outputs tables, not YAML blocks
        summary["note"] = "P4 outputs Markdown tables, not YAML blocks"
        for block_name, data in blocks.items():
            summary[block_name] = _count_items(data)

    elif phase == 5:
        # P5: Threat inventory
        threat_inventory = blocks.get("threat_inventory", {})

        if isinstance(threat_inventory, dict):
            threats = threat_inventory.get("threats", [])
            summary["threats"] = len(threats) if isinstance(threats, list) else _count_items(threats)

            # Count by STRIDE category
            stride_counts = {"S": 0, "T": 0, "R": 0, "I": 0, "D": 0, "E": 0}
            if isinstance(threats, list):
                for threat in threats:
                    if isinstance(threat, dict):
                        threat_id = threat.get("id", "") or threat.get("threat_id", "")
                        # Extract STRIDE letter from T-X-... format
                        if threat_id and len(threat_id) > 2 and threat_id.startswith("T-"):
                            stride_letter = threat_id[2]
                            if stride_letter in stride_counts:
                                stride_counts[stride_letter] += 1
            summary["threats_by_stride"] = stride_counts
        elif isinstance(threat_inventory, list):
            summary["threats"] = len(threat_inventory)

    elif phase == 6:
        # P6: Validated risks
        validated_risks = blocks.get("validated_risks", {})
        attack_paths = blocks.get("attack_paths", {})

        if isinstance(validated_risks, dict):
            risks = validated_risks.get("risk_details", validated_risks.get("risks", []))
            summary["validated_risks"] = len(risks) if isinstance(risks, list) else _count_items(risks)

            # Excluded threats
            excluded = validated_risks.get("excluded_threats", [])
            if isinstance(excluded, list):
                summary["excluded_threats"] = len(excluded)
        elif isinstance(validated_risks, list):
            summary["validated_risks"] = len(validated_risks)

        if attack_paths:
            if isinstance(attack_paths, dict):
                paths = attack_paths.get("paths", [])
                summary["attack_paths"] = len(paths) if isinstance(paths, list) else _count_items(paths)
            elif isinstance(attack_paths, list):
                summary["attack_paths"] = len(attack_paths)

    elif phase == 7:
        # P7: Mitigation plan
        mitigation_plan = blocks.get("mitigation_plan", {})

        if isinstance(mitigation_plan, dict):
            mitigations = mitigation_plan.get("mitigations", [])
            summary["mitigations"] = len(mitigations) if isinstance(mitigations, list) else _count_items(mitigations)

            # Count by priority if available
            priority_counts = {}
            if isinstance(mitigations, list):
                for mit in mitigations:
                    if isinstance(mit, dict):
                        priority = mit.get("priority", "unspecified")
                        priority_counts[priority] = priority_counts.get(priority, 0) + 1
            if priority_counts:
                summary["mitigations_by_priority"] = priority_counts
        elif isinstance(mitigation_plan, list):
            summary["mitigations"] = len(mitigation_plan)

    # Add block names for all phases
    summary["blocks"] = list(blocks.keys())

    return summary


def phase_end_protocol(
    phase: int,
    project_root: str,
    markdown_file: Optional[str] = None,
    session_id: Optional[str] = None
) -> Dict:
    """
    Execute Phase End Protocol (extract + validate + summary).

    This is a complete phase completion workflow that:
    1. Extracts YAML blocks from the phase's Markdown report
    2. Validates phase completion against requirements
    3. Generates a summary for handoff to the next phase
    4. Updates session state to mark phase as completed

    Args:
        phase: Phase number (1-8)
        project_root: Project root directory
        markdown_file: Optional markdown file path (auto-detect if not provided)
        session_id: Optional session ID (uses current session if not specified)

    Returns:
        Dict with:
        - phase: Phase number
        - extraction: Extraction result
        - validation: Validation result
        - summary: Data summary for next phase
        - overall_status: "success" | "warning" | "blocking"
        - next_phase_query: Command to query this data for next phase
    """
    result = {
        "phase": phase,
        "action": "phase_end_protocol",
        "extraction": None,
        "validation": None,
        "summary": None,
        "overall_status": None,
        "next_phase": None,
        "executed_at": datetime.now().isoformat(),
    }

    # Validate phase number
    if phase < 1 or phase > 8:
        result["overall_status"] = "error"
        result["error"] = f"Invalid phase number: {phase}. Must be 1-8."
        return result

    explicit_session_id = session_id is not None

    # Determine session ID if not provided (MUST run before FSM check - F1 fix)
    if not session_id:
        current_session_dir = get_current_session_dir(project_root)
        if current_session_dir:
            session_id = current_session_dir.name

    result["session_id"] = session_id

    # Verify session existence unconditionally (H05: prevent persistence bypass when no active session exists)
    pre_session = load_session(project_root, session_id)
    if not pre_session:
        result["overall_status"] = "error"
        result["session_updated"] = False
        result["next_phase"] = None
        result["error"] = f"Session not found: {session_id}" if explicit_session_id else "No active session found. Run --init first."
        result["hint"] = "Run --init or provide a valid --session-id"
        return result

    # FSM enforcement: verify precondition (方案A - v3.1.0 + H04 full sequential)
    if phase > 1 and pre_session:
        phases_completed = set(pre_session.get("phases_completed", []))
        required_phases = set(PHASE_DEPENDENCIES.get(phase, {}).get("requires", [])) | set(range(1, phase))
        missing_prereqs = [p for p in sorted(required_phases) if p not in phases_completed]
        if missing_prereqs:
            result["overall_status"] = "error"
            result["session_updated"] = False
            result["error"] = f"FSM violation: Phase {phase} requires Phase(s) {missing_prereqs} to be completed first"
            result["hint"] = f"Complete Phase(s) {missing_prereqs} before proceeding to Phase {phase}"
            return result

    def _snapshot_retired_canonical_sha(extracted_path: Path) -> Optional[str]:
        """Read SHA-256 of any retired canonical phase file alongside extracted_path without unlinking yet."""
        data_dir_inv = extracted_path.parent
        canon_cand = data_dir_inv / PHASE_FILE_NAMES.get(phase, f"phase{phase}.yaml")
        if not canon_cand.exists() and phase == 2:
            agg_cand = data_dir_inv / "P2_final_aggregated.yaml"
            if agg_cand.exists():
                canon_cand = agg_cand
        if canon_cand.exists() and not canon_cand.is_symlink():
            try:
                return hashlib.sha256(_safe_read_bytes(canon_cand)).hexdigest()
            except (OSError, ValueError):
                return None
        return None

    def _revoke_phase_replay_if_prior(
        invalidate_extracted_path: Optional[Path] = None,
    ) -> bool:
        invalidate_option_c = invalidate_extracted_path is not None
        retired_canonical_sha256 = (
            _snapshot_retired_canonical_sha(invalidate_extracted_path)
            if invalidate_extracted_path is not None
            else None
        )
        had_prior = (
            any(p >= phase for p in (pre_session.get("phases_completed") or []))
            or int(pre_session.get("current_phase", 1) or 1) > phase
            or pre_session.get("status") in ("completed", "p8_completed_p8r_pending")
        )
        if not had_prior and not invalidate_option_c:
            return False

        def _revoke_fn(fresh_sess: Dict[str, Any]) -> Dict[str, Any]:
            ext_st = dict(fresh_sess.get("extraction_status", {}) or {})
            rev_upd: Dict[str, Any] = {"extraction_status": ext_st}
            if had_prior:
                cur_completed = list(fresh_sess.get("phases_completed", []))
                new_completed = [p for p in cur_completed if p < phase]
                cur_cursor = int(fresh_sess.get("current_phase", phase) or phase)
                for q in range(phase, 9):
                    if f"phase{q}" in ext_st and isinstance(ext_st[f"phase{q}"], dict):
                        ext_st[f"phase{q}"] = dict(ext_st[f"phase{q}"], phase_end_completed=False)
                rev_upd["phases_completed"] = new_completed
                rev_upd["current_phase"] = min(cur_cursor, phase)
                if fresh_sess.get("status") in ("completed", "p8_completed_p8r_pending"):
                    rev_upd["status"] = "in_progress"
                    rev_upd["ended_at"] = None
            if invalidate_option_c:
                cur_p_meta = ext_st.get(f"phase{phase}") if isinstance(ext_st.get(f"phase{phase}"), dict) else {}
                retired_sha = retired_canonical_sha256
                if retired_sha is None:
                    retired_sha = cur_p_meta.get("canonical_sha256_at_extract")
                ext_st[f"phase{phase}"] = {
                    **cur_p_meta,
                    "extracted": False,
                    "active_source": "invalidated",
                    "retired_canonical_sha256": retired_sha,
                    "phase_end_completed": False,
                }
            return rev_upd

        # H04/H06: Commit durable invalidation state BEFORE unlinking stale extracted artifact
        rev_res = update_session(project_root, _revoke_fn, session_id)
        if rev_res.get("status") != "success":
            return False
        if had_prior and session_id:
            _reopen_session_queue_if_managed(
                project_root, session_id, phase, include_p8r=True, command="--reopen"
            )
        if invalidate_extracted_path is not None:
            if invalidate_extracted_path.exists() and not invalidate_extracted_path.is_symlink():
                try:
                    invalidate_extracted_path.unlink(missing_ok=True)
                except OSError as exc:
                    print(f"Warning: failed to remove stale extracted artifact {invalidate_extracted_path}: {exc}", file=sys.stderr)
            _PHASE_DATA_CACHE.clear()
        return had_prior

    # Step 1: Find markdown file and enforce symlink / root containment (F-19)
    md_path = None
    if markdown_file:
        md_path = Path(markdown_file)
        if not md_path.is_absolute():
            root_rel = Path(project_root) / markdown_file
            report_rel = Path(project_root) / "Risk_Assessment_Report" / markdown_file
            md_path = root_rel if root_rel.exists() else report_rel
    else:
        md_path = _auto_detect_markdown_file(phase, project_root, session_id)

    if md_path is not None and md_path.exists():
        try:
            _assert_safe_path(md_path, allowed_root=Path(project_root))
        except ValueError as exc:
            result["overall_status"] = "error"
            result["session_updated"] = _revoke_phase_replay_if_prior(invalidate_extracted_path=None)
            result["next_phase"] = None
            result["error"] = f"Unsafe markdown path rejected for phase {phase}: {exc}"
            return result

    if not md_path or not md_path.exists():
        # H04/H06: Missing report on replay revokes >=phase and invalidates stale extracted YAML without resurrecting retired canonical
        inv_path: Optional[Path] = None
        try:
            miss_res_path, miss_res_kind = _resolve_phase_data_path(phase, project_root, session_id=session_id)
            lingering_ext = get_phase_data_dir(project_root, session_id) / f"phase{phase}.yaml"
        except ValueError:
            miss_res_path, miss_res_kind, lingering_ext = None, None, None
        pre_ext_active = ((pre_session.get("extraction_status") or {}).get(f"phase{phase}") or {}).get("active_source")
        if miss_res_kind == "extracted" and miss_res_path is not None:
            inv_path = miss_res_path
        elif pre_ext_active == "invalidated" and lingering_ext is not None and lingering_ext.exists():
            inv_path = lingering_ext
        result["overall_status"] = "error"
        result["session_updated"] = _revoke_phase_replay_if_prior(invalidate_extracted_path=inv_path)
        result["next_phase"] = None
        result["error"] = f"Markdown file not found for phase {phase}"
        result["hint"] = f"Expected file pattern: P{phase}-*.md in Risk_Assessment_Report/"
        if markdown_file:
            result["searched_for"] = str(md_path)
        return result

    result["source_file"] = str(md_path)

    # Step 2: Resolve authoritative YAML via shared _resolve_phase_data_path (H06 parity);
    # re-extract Option-C markdown whenever raw bytes of source Markdown changed since extraction (H04)
    resolved_path, resolved_source_kind = _resolve_phase_data_path(phase, project_root, session_id=session_id)
    reextract_option_c = False
    existing_yaml = None
    if resolved_path is not None and resolved_source_kind in ("canonical", "extracted", "legacy"):
        existing_yaml = load_phase_data(phase, project_root, session_id=session_id)
        if resolved_source_kind == "extracted" and not md_path.is_symlink():
            curr_md_bytes = _safe_read_bytes(md_path, allowed_root=Path(project_root), max_bytes=MAX_YAML_BYTES)
            curr_md_sha = hashlib.sha256(curr_md_bytes).hexdigest()
            stored_sha = existing_yaml.get("source_sha256") if isinstance(existing_yaml, dict) else None
            if stored_sha is None or curr_md_sha != stored_sha:
                reextract_option_c = True

    if resolved_path is not None and resolved_source_kind in ("canonical", "extracted", "legacy") and not reextract_option_c:
        existing_blocks = _unwrap_blocks(existing_yaml)
        mode_name = "dual_output_primary" if resolved_source_kind == "canonical" else "option_c_existing"
        extraction_result = {
            "status": "success",
            "mode": mode_name,
            "source_kind": resolved_source_kind,
            "phase": phase,
            "blocks_extracted": len(existing_blocks),
            "blocks": {
                name: {"count": _count_items(val)}
                for name, val in existing_blocks.items()
            },
            "stored_to": str(resolved_path),
            "report_file": str(md_path),
            "session_id": session_id,
        }
    else:
        extraction_result = extract_from_markdown(
            os.path.abspath(str(md_path)),
            phase,
            project_root,
            session_id=session_id,
            mark_complete=False  # M9 fix: defer completion until after validation
        )
        extraction_result["source_kind"] = "extracted"

    result["extraction"] = extraction_result

    no_yaml_blocks = (
        extraction_result.get("status") == "warning"
        and extraction_result.get("blocks_extracted", 0) == 0
    )
    if extraction_result.get("error") or extraction_result.get("status") == "partial" or no_yaml_blocks:
        lingering_ext = get_phase_data_dir(project_root, session_id) / f"phase{phase}.yaml"
        pre_ext_active = ((pre_session.get("extraction_status") or {}).get(f"phase{phase}") or {}).get("active_source")
        if reextract_option_c and resolved_source_kind == "extracted" and resolved_path is not None:
            inv_path = resolved_path
        elif pre_ext_active == "invalidated" and lingering_ext.exists():
            inv_path = lingering_ext
        else:
            inv_path = None
        result["overall_status"] = "error"
        result["session_updated"] = _revoke_phase_replay_if_prior(invalidate_extracted_path=inv_path)
        result["next_phase"] = None
        result["error"] = (
            extraction_result.get("error")
            or (
                f"No YAML blocks extracted during phase {phase} replay; stale extracted artifact invalidated"
                if no_yaml_blocks
                else f"Malformed YAML block(s) during phase {phase} extraction: {extraction_result.get('errors', [])}"
            )
        )
        return result

    # Step 3: Validate phase completion
    validation_result = validate_phase(phase, project_root, session_id=session_id)
    result["validation"] = validation_result

    # Determine validation status
    validation_status = validation_result.get("status", "unknown")

    # Step 4: Generate summary for next phase
    phase_data = load_phase_data(phase, project_root, session_id=session_id)
    summary = _generate_phase_summary(phase, phase_data)
    result["summary"] = summary

    # Step 5: Atomic locked read-modify-write of session state (M9 fix: gate on validation; H04 cascade; H13 inside lock)
    new_payload_sha = _compute_canonical_payload_sha256(phase_data)
    meta_state: Dict[str, Any] = {
        "phase_end_completed": False,
        "meta_action": "update",
        "p8r_pending": False,
        "reopen_downstream_from": None,
        "reopen_inclusive_from": None,
        "reopen_p8r_only": False,
    }

    is_extraction_warning = (extraction_result.get("status") == "warning")

    def _compute_session_updates(fresh_session: Dict[str, Any]) -> Dict[str, Any]:
        phases_completed = list(fresh_session.get("phases_completed", []))
        if phase > 1:
            req_in_lock = set(PHASE_DEPENDENCIES.get(phase, {}).get("requires", [])) | set(range(1, phase))
            missing_in_lock = [p for p in sorted(req_in_lock) if p not in set(phases_completed)]
            if missing_in_lock:
                raise ValueError(f"FSM violation under lock: Phase {phase} requires {missing_in_lock}")
        existing_cursor = int(fresh_session.get("current_phase", phase) or phase)
        current_phase_cursor = existing_cursor
        phase_end_completed = False
        revoked_downstream = False

        ext_status = dict(fresh_session.get("extraction_status", {}) or {})
        prev_ext = ext_status.get(f"phase{phase}") if isinstance(ext_status.get(f"phase{phase}"), dict) else {}
        prev_accepted_sha = prev_ext.get("accepted_payload_sha256")
        had_downstream_completed = any(int(p) > phase for p in phases_completed)
        if prev_accepted_sha is not None:
            payload_changed = (new_payload_sha != prev_accepted_sha)
        else:
            payload_changed = (phase in phases_completed and had_downstream_completed)

        if validation_status not in ("blocking", "error") and validation_status != "warning" and not is_extraction_warning:
            phase_end_completed = True
            target_next = phase + 1 if phase < 8 else 8
            if payload_changed:
                # Changed valid replay: keep phase complete, revoke strictly downstream (> phase)
                kept = sorted({p for p in phases_completed if int(p) < phase} | {phase})
                phases_completed = kept
                for q in range(phase + 1, 9):
                    if f"phase{q}" in ext_status and isinstance(ext_status[f"phase{q}"], dict):
                        ext_status[f"phase{q}"] = dict(ext_status[f"phase{q}"], phase_end_completed=False)
                current_phase_cursor = target_next
                if phase < 8:
                    meta_state["reopen_downstream_from"] = phase + 1
                    revoked_downstream = True
            else:
                if phase not in phases_completed:
                    phases_completed.append(phase)
                    phases_completed.sort()
                current_phase_cursor = max(existing_cursor, target_next)
        else:
            # H04: Failed revalidation revokes failed phase AND all downstream phases derived from it
            new_completed = [p for p in phases_completed if p < phase]
            revoked_downstream = (new_completed != phases_completed) or (existing_cursor > phase)
            phases_completed = new_completed
            current_phase_cursor = min(existing_cursor, phase)
            if revoked_downstream or fresh_session.get("status") in ("completed", "p8_completed_p8r_pending"):
                meta_state["reopen_inclusive_from"] = phase

        ext_entry: Dict[str, Any] = {
            "extracted": True,
            "entities": extraction_result.get("blocks_extracted", 0),
            "blocks": list(extraction_result.get("blocks", {}).keys()),
            "phase_end_completed": phase_end_completed,
        }
        if phase_end_completed:
            ext_entry["accepted_payload_sha256"] = new_payload_sha
        elif prev_accepted_sha is not None:
            ext_entry["accepted_payload_sha256"] = prev_accepted_sha

        if extraction_result.get("source_kind") == "canonical" or extraction_result.get("mode") == "dual_output_primary":
            ext_entry["active_source"] = "canonical"
        elif extraction_result.get("source_kind") == "extracted" or (isinstance(prev_ext, dict) and prev_ext.get("active_source") == "extracted"):
            ext_entry["active_source"] = "extracted"
            if isinstance(prev_ext, dict) and "canonical_sha256_at_extract" in prev_ext:
                ext_entry["canonical_sha256_at_extract"] = prev_ext.get("canonical_sha256_at_extract")
            else:
                d_dir = get_phase_data_dir(project_root, session_id)
                c_file = d_dir / PHASE_FILE_NAMES.get(phase, f"phase{phase}.yaml")
                if not c_file.exists() and phase == 2:
                    a_file = d_dir / "P2_final_aggregated.yaml"
                    if a_file.exists():
                        c_file = a_file
                ext_entry["canonical_sha256_at_extract"] = (
                    hashlib.sha256(_safe_read_bytes(c_file)).hexdigest()
                    if (c_file.exists() and not c_file.is_symlink()) else None
                )
        ext_status[f"phase{phase}"] = ext_entry
        if not phase_end_completed:
            for q in range(phase + 1, 9):
                if f"phase{q}" in ext_status and isinstance(ext_status[f"phase{q}"], dict):
                    ext_status[f"phase{q}"] = dict(ext_status[f"phase{q}"], phase_end_completed=False)

        # H13: Inspect T-09 INSIDE the exclusive session/meta lock rather than pre-transaction (fail closed on corrupt queue)
        p8r_pending_in_lock = False
        p8r_exists_in_queue = False
        if phase == 8 and phase_end_completed and session_id:
            tq_path = _safe_session_dir(project_root, session_id) / "task_queue.yaml"
            if tq_path.is_symlink():
                raise ValueError(f"Symlink task_queue.yaml rejected: {tq_path}")
            if tq_path.exists():
                tq_data = _safe_load_yaml_unique(tq_path) or {}
                raw_tasks = tq_data.get("tasks", {})
                task_items = list(raw_tasks.values()) if isinstance(raw_tasks, dict) else (raw_tasks if isinstance(raw_tasks, list) else [])
                for tid_key, task_item in (raw_tasks.items() if isinstance(raw_tasks, dict) else enumerate(task_items)):
                    if isinstance(task_item, dict) and (str(tid_key) == "T-09" or task_item.get("id") == "T-09" or task_item.get("task_id") == "T-09"):
                        p8r_exists_in_queue = True
                        t09_st = str(task_item.get("status", "")).lower()
                        if payload_changed or t09_st not in ("completed", "done"):
                            p8r_pending_in_lock = True
                        break
            if fresh_session.get("status") == "completed" and not payload_changed and not p8r_pending_in_lock:
                p8r_pending_in_lock = False
            elif payload_changed and p8r_exists_in_queue:
                meta_state["reopen_p8r_only"] = True

        updates: Dict[str, Any] = {
            "phases_completed": phases_completed,
            "current_phase": current_phase_cursor,
            "last_phase_end_protocol": {
                "phase": phase,
                "executed_at": result["executed_at"],
                "status": validation_status,
            },
            "extraction_status": ext_status,
        }
        if phase == 8 and phase_end_completed:
            if p8r_pending_in_lock:
                updates["status"] = "p8_completed_p8r_pending"
                updates["ended_at"] = None
                meta_state["meta_action"] = "complete_pending_p8r"
            else:
                updates["status"] = "completed"
                meta_state["meta_action"] = "complete"
        else:
            if (not phase_end_completed or payload_changed) and fresh_session.get("status") in ("completed", "p8_completed_p8r_pending") and (revoked_downstream or phase <= 8):
                updates["status"] = "in_progress"
                updates["ended_at"] = None
            meta_state["meta_action"] = "update"

        meta_state["p8r_pending"] = p8r_pending_in_lock
        meta_state["phase_end_completed"] = phase_end_completed
        meta_state["current_phase"] = current_phase_cursor
        meta_state["phases_completed"] = phases_completed
        meta_state["project_name"] = fresh_session.get("project_name", "")
        return updates

    session = load_session(project_root, session_id)
    if session:
        prior_sess_snapshot = None
        prior_meta_snapshot = None
        sess_snap_file = None
        meta_snap_file = None
        if session_id:
            try:
                sdir_snap = _safe_session_dir(project_root, session_id)
                sess_snap_file = sdir_snap / "_session.yaml"
                meta_snap_file = get_phase_working_dir(project_root) / "_session_meta.yaml"
                if sess_snap_file.exists() and not sess_snap_file.is_symlink():
                    prior_sess_snapshot = _safe_read_bytes(sess_snap_file)
                if meta_snap_file.exists() and not meta_snap_file.is_symlink():
                    prior_meta_snapshot = _safe_read_bytes(meta_snap_file)
            except (OSError, ValueError):
                prior_sess_snapshot = None
                prior_meta_snapshot = None

        update_result = update_session(project_root, _compute_session_updates, session_id)
        if update_result.get("status") != "success":
            result["session_updated"] = False
            result["next_phase"] = None
            result["overall_status"] = "error"
            result["error"] = update_result.get("error", "Failed to update session state")
            return result
        try:
            if meta_state.get("reopen_inclusive_from") is not None:
                _reopen_session_queue_if_managed(
                    project_root, session_id, int(meta_state["reopen_inclusive_from"]), include_p8r=True, command="--reopen", strict=True
                )
            elif meta_state.get("reopen_downstream_from") is not None:
                _reopen_session_queue_if_managed(
                    project_root, session_id, int(meta_state["reopen_downstream_from"]), include_p8r=True, command="--reopen", strict=True
                )
            elif meta_state.get("reopen_p8r_only"):
                _reopen_session_queue_if_managed(
                    project_root, session_id, 8, only_p8r=True, command="--reopen", strict=True
                )
        except Exception as q_exc:
            if prior_sess_snapshot is not None and sess_snap_file is not None and not sess_snap_file.is_symlink():
                meta_lctx = _file_lock(meta_snap_file) if meta_snap_file is not None else contextlib.nullcontext()
                with meta_lctx:
                    with _file_lock(sess_snap_file):
                        prev_s = safe_load_yaml_bounded(prior_sess_snapshot.decode("utf-8"))
                        _atomic_dump_yaml(sess_snap_file, prev_s, sort_keys=False)
                        if prior_meta_snapshot is not None and meta_snap_file is not None and not meta_snap_file.is_symlink():
                            prev_m = safe_load_yaml_bounded(prior_meta_snapshot.decode("utf-8"))
                            _save_session_meta(project_root, prev_m)
            result["session_updated"] = False
            result["next_phase"] = None
            result["overall_status"] = "error"
            result["error"] = f"Failed to reconcile TESM queue during phase replay: {q_exc}"
            return result
        result["session_updated"] = True
    else:
        result["session_updated"] = False
        result["next_phase"] = None
        result["overall_status"] = "error"
        result["error"] = f"Session not found during update: {session_id or 'legacy'}"
        return result

    # Step 6: Prepare next phase info (suppress when blocking or error)
    next_phase_num = phase + 1 if phase < 8 else None

    if validation_status in ("blocking", "error", "warning") or is_extraction_warning:
        result["next_phase"] = None
    elif next_phase_num:
        next_phase_deps = PHASE_DEPENDENCIES.get(next_phase_num, {})
        sid_flag = f" --session-id {shlex.quote(str(session_id))}" if session_id else ""
        query_part = next_phase_deps.get('query', '--query --phase ' + str(phase) + ' --summary')
        result["next_phase"] = {
            "phase": next_phase_num,
            "depends_on": next_phase_deps.get("requires", []),
            "description": next_phase_deps.get("description", ""),
            "query_command": f'python3 "${{CLAUDE_SKILL_DIR}}/scripts/phase_data.py" {query_part} --root {shlex.quote(str(project_root))}{sid_flag}',
        }
    else:
        result["next_phase"] = {
            "phase": None,
            "message": (
                "Phase 8 completed; P8R (re-assessment) task T-09 is pending."
                if meta_state.get("p8r_pending") else
                "Phase 8 is the final phase. Workflow complete!"
            ),
        }

    # Step 7: Determine overall status
    if validation_status == "blocking":
        result["overall_status"] = "blocking"
        result["message"] = f"Phase {phase} has blocking issues that must be resolved before proceeding."
        result["action_required"] = "Fix blocking issues listed in validation result."
    elif validation_status == "warning" or extraction_result.get("status") == "warning":
        result["overall_status"] = "warning"
        result["message"] = f"Phase {phase} completed with warnings. Review before proceeding to Phase {next_phase_num}."
    elif validation_status == "passed" or validation_status == "success":
        result["overall_status"] = "success"
        result["message"] = f"Phase {phase} completed successfully. Ready for Phase {next_phase_num}." if next_phase_num else f"Phase {phase} completed. Workflow complete!"
    elif validation_status == "error":
        result["overall_status"] = "error"
        result["message"] = f"Phase {phase} validation encountered an error."
    else:
        # For phases without specific validation (P3, P4)
        if extraction_result.get("status") == "success" or extraction_result.get("blocks_extracted", 0) > 0:
            result["overall_status"] = "success"
            result["message"] = f"Phase {phase} data extracted. Ready for Phase {next_phase_num}." if next_phase_num else "Workflow complete!"
        else:
            result["overall_status"] = "warning"
            result["message"] = f"Phase {phase} completed but no structured data extracted."

    return result


# ============================================================================
# P2 Full Traversal Enhancement Functions
# ============================================================================

def p2_extract_traversal_tasks(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P2.0: Extract traversal tasks from P1 data for sub-agent dispatch.

    Reads P1_project_context.yaml and generates P2_traversal_tasks.yaml
    with tasks for analyzing each module and entry point.

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with extraction result and task summary
    """
    result = {
        "command": "p2_extract_tasks",
        "status": "error",
        "tasks_generated": 0,
        "output_file": None,
    }

    try:
        # Get data directory
        data_dir = get_phase_data_dir(project_root, session_id)
        if not data_dir.exists():
            result["error"] = f"Data directory not found: {data_dir}"
            return result

        # Read P1 data via load_phase_data (supports both Dual-Output P1_project_context.yaml and Option-C phase1.yaml)
        p1_raw = load_phase_data(1, project_root, session_id=session_id)
        if not p1_raw:
            result["error"] = f"P1 data not found in {data_dir}"
            return result
        p1_data = _unwrap_blocks(p1_raw)

        # Extract modules and entry points
        modules = p1_data.get("module_inventory", {}).get("modules", [])

        # P1-DATA-01 FIX: Handle P1's categorized entry point structure
        # P1 outputs: api_entries[], ui_entries[], system_entries[], hidden_entries[]
        # P2 needs: flat entry_points[] list
        entry_point_inventory = p1_data.get("entry_point_inventory", {})
        entry_points = []

        # Collect from all categorized entry point lists (P1 structure)
        ENTRY_POINT_CATEGORIES = ["api_entries", "ui_entries", "system_entries", "hidden_entries"]
        for category in ENTRY_POINT_CATEGORIES:
            category_entries = entry_point_inventory.get(category, [])
            if isinstance(category_entries, list):
                for ep in category_entries:
                    if isinstance(ep, dict):
                        # Add source category for traceability
                        ep["_source_category"] = category
                        entry_points.append(ep)

        # Fallback: check for flat entry_points[] if categorized structure not found
        if not entry_points:
            entry_points = entry_point_inventory.get("entry_points", [])

        # Also check alternative top-level keys
        if not modules:
            modules = p1_data.get("modules", [])
        if not entry_points:
            entry_points = p1_data.get("entry_points", [])

        # Generate traversal tasks
        traversal_tasks = []
        task_seq = 1

        # Module analysis tasks
        for module in modules:
            module_id = module.get("id", f"M-{task_seq:03d}")
            module_name = module.get("name", module.get("path", "Unknown"))
            priority = "high" if module.get("security_relevant", False) else "medium"

            traversal_tasks.append({
                "task_id": f"TT-{task_seq:03d}",
                "type": "module_analysis",
                "target_id": module_id,
                "target_name": module_name,
                "priority": priority,
                "estimated_complexity": _estimate_complexity(module),
                "status": "pending",
            })
            task_seq += 1

        # Entry point analysis tasks
        for ep in entry_points:
            ep_id = ep.get("id", f"EP-{task_seq:03d}")
            ep_name = ep.get("path", ep.get("name", "Unknown"))
            # Entry points from external interfaces are higher priority
            priority = "high" if ep.get("layer", "L1") == "L1" else "medium"

            traversal_tasks.append({
                "task_id": f"TT-{task_seq:03d}",
                "type": "entry_point_analysis",
                "target_id": ep_id,
                "target_name": ep_name,
                "priority": priority,
                "estimated_complexity": _estimate_complexity(ep),
                "status": "pending",
            })
            task_seq += 1

        # Create output structure
        now = datetime.now().isoformat()
        output_data = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id or "default",
            "generated_at": now,
            "source_p1": {
                "total_modules": len(modules),
                "total_entry_points": len(entry_points),
                "total_high_risk_paths": sum(1 for t in traversal_tasks if t["priority"] == "high"),
            },
            "traversal_tasks": traversal_tasks,
            "task_summary": {
                "total_tasks": len(traversal_tasks),
                "by_type": {
                    "module_analysis": sum(1 for t in traversal_tasks if t["type"] == "module_analysis"),
                    "entry_point_analysis": sum(1 for t in traversal_tasks if t["type"] == "entry_point_analysis"),
                },
                "by_priority": {
                    "high": sum(1 for t in traversal_tasks if t["priority"] == "high"),
                    "medium": sum(1 for t in traversal_tasks if t["priority"] == "medium"),
                    "low": sum(1 for t in traversal_tasks if t["priority"] == "low"),
                },
            },
        }

        # Write output file atomically under lock
        output_file = data_dir / "P2_traversal_tasks.yaml"
        with _file_lock(output_file):
            _atomic_dump_yaml(output_file, output_data, sort_keys=False)

        result["status"] = "success"
        result["tasks_generated"] = len(traversal_tasks)
        result["output_file"] = str(output_file)
        result["task_summary"] = output_data["task_summary"]

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["error"] = str(e)

    return result


def _estimate_complexity(item: Dict) -> int:
    """Estimate task complexity (1-5) based on item properties."""
    complexity = 2  # Base complexity

    # Increase for security-relevant items
    if item.get("security_relevant", False):
        complexity += 1

    # Increase for multiple entry points (L10 fix: differentiate >5 from >2)
    entry_points = item.get("entry_points", [])
    if len(entry_points) > 5:
        complexity += 2
    elif len(entry_points) > 2:
        complexity += 1

    # Increase for external-facing interfaces
    if item.get("layer") == "L1":
        complexity += 1

    return min(complexity, 5)


def p2_merge_traversal_results(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P2.T.2: Merge all P2_traverse_{NNN}.yaml files into P2_full_traversal.yaml.

    Collects all sub-agent outputs, deduplicates elements, and creates
    a unified traversal result.

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with merge result and statistics
    """
    result = {
        "command": "p2_merge_traversal",
        "status": "error",
        "source_files": [],
        "merged_counts": {},
        "output_file": None,
    }

    try:
        # Get data directory
        data_dir = get_phase_data_dir(project_root, session_id)
        if not data_dir.exists():
            result["error"] = f"Data directory not found: {data_dir}"
            return result

        # Find all P2_traverse_*.yaml files
        traverse_files = list(data_dir.glob("P2_traverse_*.yaml"))
        if not traverse_files:
            result["error"] = "No P2_traverse_*.yaml files found"
            return result

        result["source_files"] = [str(f) for f in traverse_files]

        # Collect all elements
        all_interfaces = []
        all_data_flows = []
        all_call_flows = []
        all_data_stores = []
        deduplication_log = []

        for tf in traverse_files:
            data = _safe_load_yaml_unique(tf)

            if not data:
                continue

            discovered = data.get("discovered_elements", {})

            # Collect elements (will deduplicate later)
            all_interfaces.extend(discovered.get("interfaces", []))
            all_data_flows.extend(discovered.get("data_flows", []))
            all_call_flows.extend(discovered.get("call_flows", []))
            all_data_stores.extend(discovered.get("data_stores", []))

        # Deduplicate elements by ID
        interfaces, dup_log = _deduplicate_elements(all_interfaces, "interfaces")
        deduplication_log.extend(dup_log)

        data_flows, dup_log = _deduplicate_elements(all_data_flows, "data_flows")
        deduplication_log.extend(dup_log)

        call_flows, dup_log = _deduplicate_elements(all_call_flows, "call_flows")
        deduplication_log.extend(dup_log)

        data_stores, dup_log = _deduplicate_elements(all_data_stores, "data_stores")
        deduplication_log.extend(dup_log)

        # Create output structure
        now = datetime.now().isoformat()
        output_data = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id or "default",
            "merged_at": now,
            "source_files": [f.name for f in traverse_files],
            "merged_elements": {
                "interfaces": interfaces,
                "data_flows": data_flows,
                "call_flows": call_flows,
                "data_stores": data_stores,
            },
            "deduplication_log": deduplication_log,
            "aggregate_metrics": {
                "total_interfaces": len(interfaces),
                "total_data_flows": len(data_flows),
                "total_call_flows": len(call_flows),
                "total_data_stores": len(data_stores),
            },
        }

        # Write output file atomically under file lock
        output_file = data_dir / "P2_full_traversal.yaml"
        with _file_lock(output_file):
            _atomic_dump_yaml(output_file, output_data, sort_keys=False)

        result["status"] = "success"
        result["merged_counts"] = output_data["aggregate_metrics"]
        result["output_file"] = str(output_file)
        result["deduplication_count"] = len(deduplication_log)

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["error"] = str(e)

    return result


def _deduplicate_elements(elements: List[Dict], element_type: str) -> Tuple[List[Dict], List[Dict]]:
    """
    Deduplicate elements by ID, keeping the most complete version.

    Returns:
        Tuple of (deduplicated_list, deduplication_log)
    """
    seen = {}
    log = []

    for elem in elements:
        elem_id = elem.get("id")
        if not elem_id:
            continue

        if elem_id in seen:
            # Keep the version with more fields
            existing = seen[elem_id]
            if len(elem) > len(existing):
                log.append({
                    "original_id": elem_id,
                    "action": "replaced",
                    "reason": f"New version has more fields ({len(elem)} vs {len(existing)})",
                    "element_type": element_type,
                })
                seen[elem_id] = elem
            else:
                log.append({
                    "original_id": elem_id,
                    "action": "kept_existing",
                    "reason": "Duplicate found, kept existing version",
                    "element_type": element_type,
                })
        else:
            seen[elem_id] = elem

    return list(seen.values()), log


def p2_validate_coverage(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P2.T.3: Validate 100% coverage and generate coverage report.

    Compares traversal results against P1 enumeration to ensure
    all modules and entry points have been analyzed.

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with coverage validation result
    """
    result = {
        "command": "p2_validate_coverage",
        "status": "error",
        "coverage_metrics": {},
        "overall_status": "UNKNOWN",
        "output_file": None,
    }

    try:
        # Get data directory
        data_dir = get_phase_data_dir(project_root, session_id)
        if not data_dir.exists():
            result["error"] = f"Data directory not found: {data_dir}"
            return result

        # Read P1 data via load_phase_data (supports both Dual-Output and Option-C)
        p1_raw = load_phase_data(1, project_root, session_id=session_id)
        if not p1_raw:
            result["error"] = f"P1 data not found in {data_dir}"
            return result
        p1_data = _unwrap_blocks(p1_raw)

        # Read traversal tasks for expected counts
        tasks_file = data_dir / "P2_traversal_tasks.yaml"
        if not tasks_file.exists():
            result["error"] = f"Traversal tasks file not found. Run --p2-extract-tasks first."
            return result

        tasks_data = _safe_load_yaml_unique(tasks_file) or {}

        # Read merged traversal results
        traversal_file = data_dir / "P2_full_traversal.yaml"
        if not traversal_file.exists():
            result["error"] = f"Full traversal file not found. Run --p2-merge-traversal first."
            return result

        traversal_data = _safe_load_yaml_unique(traversal_file) or {}

        # Also read dfd_elements if exists (from P2.5)
        dfd_file = data_dir / "P2_dfd_elements.yaml"
        dfd_data = _safe_load_yaml_unique(dfd_file) if dfd_file.exists() else None

        # Calculate coverage metrics
        source_p1 = tasks_data.get("source_p1", {})
        total_modules = source_p1.get("total_modules", 0)
        total_entry_points = source_p1.get("total_entry_points", 0)

        merged = traversal_data.get("merged_elements", {})
        raw_interfaces = [iface for iface in (merged.get("interfaces", []) or []) if isinstance(iface, dict)]
        traversed_interfaces = len(raw_interfaces)
        raw_flows = [fl for fl in (merged.get("data_flows", []) or []) if isinstance(fl, dict)]
        traversed_data_flows = len(raw_flows)
        traversed_call_flows = len(merged.get("call_flows", []))
        raw_stores = merged.get("data_stores", []) or []
        traversed_data_stores = len(raw_stores)
        stores_with_access = sum(
            1 for ds in raw_stores
            if isinstance(ds, dict) and ds.get("access_patterns")
        )

        # Build valid interface/entry-point references present on traversed data_flows (H12 per-interface check)
        # Require non-empty source & destination endpoints and disambiguate shared entry points across interfaces.
        all_iface_ids = {str(iface.get("id") or "").strip() for iface in raw_interfaces if str(iface.get("id") or "").strip()}
        ep_iface_counts: Dict[str, int] = {}
        for iface in raw_interfaces:
            ep_r = str(iface.get("entry_point_id") or "").strip()
            if ep_r:
                ep_iface_counts[ep_r] = ep_iface_counts.get(ep_r, 0) + 1

        flow_explicit_iface_refs: Set[str] = set()
        flow_unscoped_ep_refs: Set[str] = set()
        for flow in raw_flows:
            src_v = str(
                flow.get("source") or flow.get("source_id") or flow.get("from") or flow.get("from_id") or ""
            ).strip()
            dst_v = str(
                flow.get("destination") or flow.get("destination_id") or flow.get("to") or flow.get("to_id") or ""
            ).strip()
            if not src_v or not dst_v:
                continue
            if_refs: List[str] = []
            ep_refs: List[str] = []
            raw_if = flow.get("interface_id")
            if raw_if not in (None, ""):
                if_refs.append(str(raw_if).strip())
            for item in (flow.get("interface_ids") or [] if isinstance(flow.get("interface_ids"), list) else [flow.get("interface_ids")]):
                s_val = str(item or "").strip()
                if s_val:
                    if_refs.append(s_val)
            raw_ep = flow.get("entry_point_id")
            if raw_ep not in (None, ""):
                ep_s = str(raw_ep).strip()
                if ep_s in all_iface_ids:
                    if_refs.append(ep_s)
                else:
                    ep_refs.append(ep_s)
            for item in (flow.get("entry_points") or [] if isinstance(flow.get("entry_points"), list) else [flow.get("entry_points")]):
                s_val = str(item or "").strip()
                if not s_val:
                    continue
                if s_val in all_iface_ids or s_val.upper().startswith("IF-"):
                    if_refs.append(s_val)
                else:
                    ep_refs.append(s_val)

            iface_scoped = bool(if_refs) or (src_v in all_iface_ids) or (dst_v in all_iface_ids)
            for ir in if_refs:
                flow_explicit_iface_refs.add(ir)
            for er in ep_refs:
                if not iface_scoped and ep_iface_counts.get(er, 0) <= 1:
                    flow_unscoped_ep_refs.add(er)
            flow_explicit_iface_refs.add(src_v)
            flow_explicit_iface_refs.add(dst_v)

        flow_link_refs = flow_explicit_iface_refs | flow_unscoped_ep_refs
        interfaces_with_flow = 0
        uncovered_interfaces = []
        covered_iface_eps: Set[str] = set()
        for iface in raw_interfaces:
            iid = str(iface.get("id", "") or "").strip()
            ep_ref = str(iface.get("entry_point_id", "") or "").strip()
            if iid:
                matched_flow = (iid in flow_explicit_iface_refs) or (bool(ep_ref) and ep_ref in flow_unscoped_ep_refs)
            else:
                matched_flow = bool(ep_ref) and (ep_ref in flow_link_refs)
            if matched_flow:
                interfaces_with_flow += 1
                if ep_ref:
                    covered_iface_eps.add(ep_ref)
            else:
                uncovered_interfaces.append({
                    "id": iid or ep_ref or "<unnamed>",
                    "entry_point_id": ep_ref,
                    "path": iface.get("path", ""),
                })

        # Check which tasks were completed
        tasks = tasks_data.get("traversal_tasks", [])
        completed_modules = sum(1 for t in tasks
                               if t["type"] == "module_analysis" and t.get("status") == "completed")
        completed_entry_points = sum(1 for t in tasks
                                    if t["type"] == "entry_point_analysis" and t.get("status") == "completed")

        # P2-FIX-03: Use actual task completion status, not optimistic estimates
        # Count tasks by analyzing merged traversal results more precisely
        if merged:
            # Count unique module IDs from discovered elements
            discovered_module_ids = set()
            for element_list in merged.values():
                if isinstance(element_list, list):
                    for elem in element_list:
                        if isinstance(elem, dict) and elem.get("module_id"):
                            discovered_module_ids.add(elem["module_id"])

            # Update completion counts based on actual discovery
            if discovered_module_ids:
                completed_modules = min(len(discovered_module_ids), total_modules)

            # For entry points, check if we have corresponding data flows
            discovered_ep_ids = set()
            for flow in merged.get("data_flows", []):
                if isinstance(flow, dict) and flow.get("entry_point_id"):
                    discovered_ep_ids.add(flow["entry_point_id"])
            if discovered_ep_ids:
                completed_entry_points = min(len(discovered_ep_ids), total_entry_points)

        # Build coverage metrics
        coverage_metrics = {
            "modules": {
                "analyzed": completed_modules,
                "total": total_modules,
                "coverage": completed_modules / total_modules if total_modules > 0 else 1.0,
                "status": "PASS" if completed_modules >= total_modules else "FAIL",
            },
            "entry_points": {
                "analyzed": completed_entry_points,
                "total": total_entry_points,
                "coverage": completed_entry_points / total_entry_points if total_entry_points > 0 else 1.0,
                "status": "PASS" if completed_entry_points >= total_entry_points else "FAIL",
            },
            # P2-FIX-03 & H12: Per-interface/per-EP data_flow traceability (not mere aggregate flow count)
            "interfaces": {
                "with_data_flow": interfaces_with_flow,
                "total": max(total_entry_points, traversed_interfaces, 1 if traversed_data_flows else 0),
                "coverage": (
                    min(1.0, interfaces_with_flow / max(total_entry_points, traversed_interfaces))
                    if max(total_entry_points, traversed_interfaces) > 0
                    else (1.0 if traversed_data_flows > 0 else 0.0)
                ),
                "status": (
                    "PASS"
                    if (
                        not uncovered_interfaces
                        and (traversed_interfaces > 0 or total_entry_points == 0)
                        and (traversed_interfaces == 0 or interfaces_with_flow == traversed_interfaces)
                        and traversed_data_flows > 0
                    )
                    else "FAIL"
                ),
            },
            # P2-FIX-03: Data stores coverage - require actual access_patterns on discovered stores
            "data_stores": {
                "with_access_pattern": stores_with_access,
                "total": max(1, traversed_data_stores),
                "coverage": (stores_with_access / traversed_data_stores) if traversed_data_stores > 0 else 0.0,
                "status": "PASS" if (traversed_data_stores > 0 and stores_with_access == traversed_data_stores) else "FAIL",
            },
        }

        # Check iteration count from existing coverage report
        existing_report = data_dir / "P2_coverage_report.yaml"
        current_iteration = 1
        if existing_report.exists():
            existing = _safe_load_yaml_unique(existing_report) or {}
            current_iteration = existing.get("iteration", 0) + 1

        max_iterations = 3

        # P2-GAP-03 fix: Task-based gap identification (identify SPECIFIC uncovered items)
        gaps = []
        uncovered_modules = []
        uncovered_entry_points = []

        # Get P1 module inventory
        p1_modules = p1_data.get("module_inventory", {}).get("modules", [])
        p1_entry_points = []
        ep_inventory = p1_data.get("entry_point_inventory", {})
        for key in ["api_entries", "ui_entries", "system_entries", "hidden_entries"]:
            p1_entry_points.extend(ep_inventory.get(key, []))

        # Get covered items from traversal
        covered_module_ids = set()
        covered_ep_ids = set()

        # From traversal data - check target_id, module_id, and target (backward compatibility)
        for task in tasks:
            if task.get("status") == "completed":
                if task["type"] == "module_analysis":
                    mod_id = task.get("target_id") or task.get("module_id") or task.get("target", "")
                    if mod_id:
                        covered_module_ids.add(mod_id)
                elif task["type"] == "entry_point_analysis":
                    ep_id = task.get("target_id") or task.get("entry_point_id") or task.get("target", "")
                    if ep_id:
                        covered_ep_ids.add(ep_id)

        # From merged elements (more reliable)
        for interface in merged.get("interfaces", []):
            if interface.get("module_id"):
                covered_module_ids.add(interface["module_id"])
            if interface.get("entry_point_id"):
                covered_ep_ids.add(interface["entry_point_id"])

        # Identify specific uncovered items
        for module in p1_modules:
            mod_id = module.get("id", module.get("path", ""))
            if mod_id and mod_id not in covered_module_ids:
                uncovered_modules.append({
                    "id": mod_id,
                    "name": module.get("name", "Unknown"),
                    "path": module.get("path", ""),
                    "security_level": module.get("security_level", "MEDIUM"),
                })

        for ep in p1_entry_points:
            ep_id = ep.get("id", "")
            if ep_id and ep_id not in covered_ep_ids:
                uncovered_entry_points.append({
                    "id": ep_id,
                    "path": ep.get("path", ""),
                    "type": ep.get("type", "unknown"),
                    "module": ep.get("module", ""),
                })

        # Intersect observed coverage against expected P1 inventories and cap ratio <= 1.0 (H12 fix)
        expected_mod_ids = {m.get("id", m.get("path", "")) for m in p1_modules if isinstance(m, dict) and m.get("id", m.get("path", ""))}
        expected_ep_ids = {ep.get("id", "") for ep in p1_entry_points if isinstance(ep, dict) and ep.get("id", "")}
        matched_mod_ids = covered_module_ids.intersection(expected_mod_ids)
        matched_ep_ids = covered_ep_ids.intersection(expected_ep_ids)

        coverage_metrics["modules"]["analyzed"] = len(matched_mod_ids)
        coverage_metrics["modules"]["coverage"] = min(1.0, len(matched_mod_ids) / len(expected_mod_ids)) if expected_mod_ids else 1.0
        coverage_metrics["modules"]["status"] = "PASS" if (not uncovered_modules and len(matched_mod_ids) == len(expected_mod_ids)) else "FAIL"

        coverage_metrics["entry_points"]["analyzed"] = len(matched_ep_ids)
        coverage_metrics["entry_points"]["coverage"] = min(1.0, len(matched_ep_ids) / len(expected_ep_ids)) if expected_ep_ids else 1.0
        coverage_metrics["entry_points"]["status"] = "PASS" if (not uncovered_entry_points and len(matched_ep_ids) == len(expected_ep_ids)) else "FAIL"

        for _mkey in ("interfaces", "data_stores"):
            if isinstance(coverage_metrics.get(_mkey), dict) and isinstance(coverage_metrics[_mkey].get("coverage"), (int, float)):
                coverage_metrics[_mkey]["coverage"] = min(1.0, float(coverage_metrics[_mkey]["coverage"]))

        # H12: Ensure expected P1 entry points also have corresponding data_flows when interfaces are omitted or partial
        eps_without_flow = [
            ep_id for ep_id in sorted(expected_ep_ids)
            if ep_id not in flow_link_refs and ep_id not in covered_iface_eps
        ]
        if expected_ep_ids and not raw_interfaces:
            ep_flow_covered = len(expected_ep_ids) - len(eps_without_flow)
            coverage_metrics["interfaces"]["with_data_flow"] = ep_flow_covered
            coverage_metrics["interfaces"]["total"] = len(expected_ep_ids)
            coverage_metrics["interfaces"]["coverage"] = min(1.0, ep_flow_covered / len(expected_ep_ids))
            coverage_metrics["interfaces"]["status"] = "PASS" if not eps_without_flow else "FAIL"
        elif eps_without_flow:
            coverage_metrics["interfaces"]["status"] = "FAIL"

        # Build detailed gaps
        if uncovered_modules:
            gaps.append({
                "gap_type": "uncovered_module",
                "count": len(uncovered_modules),
                "reason": "Modules not covered by traversal",
                "items": uncovered_modules[:20],  # Limit to first 20
                "truncated": len(uncovered_modules) > 20,
            })
        if uncovered_entry_points:
            gaps.append({
                "gap_type": "uncovered_entry_point",
                "count": len(uncovered_entry_points),
                "reason": "Entry points not covered by traversal",
                "items": uncovered_entry_points[:20],  # Limit to first 20
                "truncated": len(uncovered_entry_points) > 20,
            })
        if uncovered_interfaces or eps_without_flow:
            gaps.append({
                "gap_type": "uncovered_interface_data_flow",
                "count": max(len(uncovered_interfaces), len(eps_without_flow)),
                "reason": "Interfaces/entry points without corresponding data_flow",
                "items": (uncovered_interfaces or [{"id": eid} for eid in eps_without_flow])[:20],
                "truncated": max(len(uncovered_interfaces), len(eps_without_flow)) > 20,
            })

        # Recompute overall status after actual intersected counts and gap lists
        all_pass = (
            all(m["status"] == "PASS" for m in coverage_metrics.values())
            and not uncovered_modules
            and not uncovered_entry_points
            and not uncovered_interfaces
            and not eps_without_flow
        )
        overall_status = "PASS" if all_pass else "FAIL"

        # Check if should halt after third failed round (F-06)
        if current_iteration >= max_iterations and overall_status != "PASS":
            overall_status = "HALTED"

        # Calculate overall coverage percentage (average of all metrics, converted to %)
        # P2-FIX-02: Add top-level coverage_percentage for p2_final_aggregate compatibility
        all_coverage_values = [
            m.get("coverage", 0) for m in coverage_metrics.values() if isinstance(m, dict)
        ]
        overall_coverage_pct = (
            sum(all_coverage_values) / len(all_coverage_values) * 100
            if all_coverage_values else 0
        )

        # Build output
        now = datetime.now().isoformat()
        output_data = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id or "default",
            "validated_at": now,
            "coverage_percentage": round(overall_coverage_pct, 2),  # P2-FIX-02: Top-level key
            "coverage_metrics": coverage_metrics,
            "overall_status": overall_status,
            # P2-GAP-04: Use both 'iteration' and 'iteration_number' for backward compatibility
            "iteration": current_iteration,
            "iteration_number": current_iteration,  # Explicit iteration_number field
            "max_iterations": max_iterations,
            "gaps": gaps,
            "validation_result": {
                "ready_for_phase_3": overall_status == "PASS",
                "blocking_issues": [g["gap_type"] for g in gaps] if gaps else [],
                "warnings": [],
            },
        }

        # Write output file atomically under file lock
        output_file = data_dir / "P2_coverage_report.yaml"
        with _file_lock(output_file):
            _atomic_dump_yaml(output_file, output_data, sort_keys=False)

        result["status"] = "success"
        result["coverage_metrics"] = coverage_metrics
        result["overall_status"] = overall_status
        # P2-GAP-04: Include both iteration and iteration_number in result
        result["iteration"] = current_iteration
        result["iteration_number"] = current_iteration
        result["output_file"] = str(output_file)
        result["ready_for_phase_3"] = output_data["validation_result"]["ready_for_phase_3"]

        if overall_status == "HALTED":
            result["halt_reason"] = f"Coverage threshold not met after {max_iterations} iterations"
            result["user_decision_required"] = True

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["error"] = str(e)

    return result


# P2-GAP-06: Root cause categories for gap analysis
GAP_ROOT_CAUSES = {
    "timeout": {
        "description": "Sub-agent timeout during analysis",
        "severity": "medium",
        "remediation": "Retry with increased timeout or split into smaller tasks",
    },
    "code_complexity": {
        "description": "Code too complex for automated analysis",
        "severity": "high",
        "remediation": "Manual review required or simplify target scope",
    },
    "missing_handler": {
        "description": "Route/endpoint handler not found in code",
        "severity": "medium",
        "remediation": "Check if handler exists in different file or is dynamically generated",
    },
    "dynamic_routing": {
        "description": "Routes are dynamically generated at runtime",
        "severity": "low",
        "remediation": "Trace runtime behavior or document as dynamic endpoint",
    },
    "external_dependency": {
        "description": "Module depends on external service not in codebase",
        "severity": "low",
        "remediation": "Document as external boundary in DFD",
    },
    "incomplete_traversal": {
        "description": "Traversal started but not completed",
        "severity": "medium",
        "remediation": "Resume from last checkpoint or retry",
    },
    "unknown": {
        "description": "Unknown root cause",
        "severity": "high",
        "remediation": "Manual investigation required",
    },
}


def _classify_gap_root_cause(gap: Dict, task: Optional[Dict] = None) -> str:
    """
    P2-GAP-06: Classify the root cause of a coverage gap.

    Args:
        gap: Gap information from coverage validation
        task: Optional task information that may contain failure details

    Returns:
        Root cause category key
    """
    gap_type = gap.get("gap_type", "")
    items = gap.get("items", [])

    # Check task status for clues
    if task:
        status = task.get("status", "")
        error = task.get("error", "")

        if "timeout" in error.lower():
            return "timeout"
        if "complex" in error.lower() or "too large" in error.lower():
            return "code_complexity"
        if status == "in_progress":
            return "incomplete_traversal"

    # Analyze gap items for patterns
    for item in items[:5]:  # Check first 5 items
        path = item.get("path", "")
        name = item.get("name", "")

        # Dynamic routing indicators
        if any(kw in path.lower() for kw in ["dynamic", "wildcard", "[", ":"]):
            return "dynamic_routing"

        # External dependency indicators
        if any(kw in name.lower() for kw in ["external", "third_party", "sdk", "client"]):
            return "external_dependency"

        # Missing handler indicators
        if gap_type == "uncovered_entry_point":
            return "missing_handler"

    # Default classification based on gap type
    if gap_type == "uncovered_module":
        return "code_complexity"
    elif gap_type == "uncovered_entry_point":
        return "missing_handler"

    return "unknown"


def p2_gap_analysis(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P2.T.3: Identify gaps and generate remediation tasks.

    Called when coverage < 100% to create supplemental traversal tasks.

    Enhanced with P2-GAP-06: Root cause analysis for gaps.

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with gap analysis, root causes, and remediation tasks
    """
    result = {
        "command": "p2_gap_analysis",
        "status": "error",
        "gaps_identified": [],
        "gap_root_causes": {},  # P2-GAP-06: Root cause summary
        "remediation_tasks": [],
        "output_file": None,
    }

    try:
        # Get data directory
        data_dir = get_phase_data_dir(project_root, session_id)
        if not data_dir.exists():
            result["error"] = f"Data directory not found: {data_dir}"
            return result

        # Read coverage report
        coverage_file = data_dir / "P2_coverage_report.yaml"
        if not coverage_file.exists():
            result["error"] = "Coverage report not found. Run --p2-validate-coverage first."
            return result

        coverage_data = _safe_load_yaml_unique(coverage_file) or {}

        # Enforce HALTED / max-iteration stop before generating round-4 remediation tasks
        cov_status = str(coverage_data.get("overall_status", "")).upper()
        iteration = int(coverage_data.get("iteration", coverage_data.get("iteration_number", 1)) or 1)
        gaps = coverage_data.get("gaps", [])
        if cov_status == "HALTED" or (gaps and iteration >= 3):
            return {
                "command": "p2_gap_analysis",
                "status": "HALTED",
                "overall_status": "HALTED",
                "user_decision_required": True,
                "halt_reason": coverage_data.get("halt_reason") or "Maximum P2 traversal iterations (3) reached",
                "error": "Maximum iterations (3) reached (HALTED). Manual user decision required.",
                "gaps_identified": gaps,
                "gap_root_causes": {},
                "remediation_tasks": [],
                "output_file": None,
            }

        # Read original traversal tasks
        tasks_file = data_dir / "P2_traversal_tasks.yaml"
        if not tasks_file.exists():
            result["error"] = "Traversal tasks file not found."
            return result

        tasks_data = _safe_load_yaml_unique(tasks_file) or {}

        # Read P1 data (Dual-Output or Option-C)
        p1_raw = load_phase_data(1, project_root, session_id=session_id)
        p1_data = _unwrap_blocks(p1_raw) if p1_raw else {}

        coverage_metrics = coverage_data.get("coverage_metrics", {})

        # Find incomplete tasks and build task lookup
        original_tasks = tasks_data.get("traversal_tasks", [])
        incomplete_tasks = [t for t in original_tasks if t.get("status") != "completed"]
        task_lookup = {t.get("target_id", ""): t for t in original_tasks}

        # P2-GAP-06: Analyze root causes for all gaps
        root_cause_summary = {}
        for gap in gaps:
            # Find related task if any
            items = gap.get("items", [])
            for item in items[:5]:
                item_id = item.get("id", "")
                related_task = task_lookup.get(item_id)

                # Classify root cause
                root_cause = _classify_gap_root_cause(gap, related_task)
                item["root_cause"] = root_cause
                item["root_cause_details"] = GAP_ROOT_CAUSES.get(root_cause, GAP_ROOT_CAUSES["unknown"])

                # Aggregate root causes
                if root_cause not in root_cause_summary:
                    root_cause_summary[root_cause] = {
                        "count": 0,
                        "items": [],
                        **GAP_ROOT_CAUSES.get(root_cause, GAP_ROOT_CAUSES["unknown"]),
                    }
                root_cause_summary[root_cause]["count"] += 1
                root_cause_summary[root_cause]["items"].append(item_id)

        # Generate remediation tasks with enhanced root cause info
        remediation_tasks = []
        gap_seq = 1

        for gap in gaps:
            gap_type = gap.get("gap_type", "unknown")
            items = gap.get("items", [])

            # P2-GAP-06: Enhanced remediation task generation based on root cause
            for item in items:
                item_id = item.get("id", "")
                root_cause = item.get("root_cause", "unknown")
                root_cause_info = GAP_ROOT_CAUSES.get(root_cause, GAP_ROOT_CAUSES["unknown"])

                # Determine task type based on gap type
                if gap_type == "uncovered_module":
                    task_type = "module_analysis"
                elif gap_type == "uncovered_entry_point":
                    task_type = "entry_point_analysis"
                else:
                    task_type = "general_analysis"

                # Adjust priority based on root cause severity
                severity = root_cause_info.get("severity", "medium")
                priority = {"high": "critical", "medium": "high", "low": "medium"}.get(severity, "medium")

                remediation_tasks.append({
                    "task_id": f"TT-GAP-{gap_seq:03d}",
                    "type": task_type,
                    "target_id": item_id,
                    "target_name": item.get("name", item.get("path", "Unknown")),
                    "priority": priority,
                    "status": "pending",
                    "iteration_number": iteration + 1,  # P2-GAP-04: Consistent field name
                    "root_cause": root_cause,
                    "remediation_hint": root_cause_info.get("remediation", ""),
                    "reason": f"Gap remediation: {root_cause_info.get('description', 'Unknown cause')}",
                })
                gap_seq += 1

        # Build output
        now = datetime.now().isoformat()
        output_data = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id or "default",
            "analyzed_at": now,
            "gaps_identified": gaps,
            "root_cause_summary": root_cause_summary,  # P2-GAP-06: Root cause analysis
            "remediation_tasks": remediation_tasks,
            "iteration_status": {
                "current": iteration,
                "iteration_number": iteration,  # P2-GAP-04: Explicit iteration_number
                "max": 3,
                "next_action": "dispatch_gap_tasks" if remediation_tasks else "manual_review",
            },
        }

        # Write output file atomically under lock
        output_file = data_dir / "P2_gap_tasks.yaml"
        with _file_lock(output_file):
            _atomic_dump_yaml(output_file, output_data, sort_keys=False)

        result["status"] = "success"
        result["gaps_identified"] = gaps
        result["gap_root_causes"] = root_cause_summary
        result["remediation_tasks"] = remediation_tasks
        result["remediation_count"] = len(remediation_tasks)
        result["output_file"] = str(output_file)
        result["iteration_number"] = iteration + 1  # P2-GAP-04: Consistent field name

        if iteration >= 3:
            result["warning"] = "This is the final iteration. If gaps persist, workflow will halt."
            result["halt_recommended"] = True

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["error"] = str(e)

    return result


# ============================================================================
# P2 Final Aggregation (P2-GAP-01 fix)
# ============================================================================

def p2_final_aggregation(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P2.F: Final aggregation of Critical Track + Full Traversal Track outputs.

    This function merges:
    - P2_dfd_elements.yaml (Critical Track output from P2.1-P2.5)
    - P2_full_traversal.yaml (Full Traversal Track output)
    - P2_coverage_report.yaml (Coverage validation)

    Produces the final P2 output that passes to P3.

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with aggregated P2 results
    """
    result = {
        "command": "p2_final_aggregation",
        "status": "error",
        "aggregation_complete": False,
    }

    try:
        data_dir = get_phase_data_dir(project_root, session_id)
        if not data_dir.exists():
            result["error"] = f"Data directory not found: {data_dir}"
            return result

        # Load all P2 source files
        sources = {}
        source_files = {
            "critical_track": data_dir / "P2_dfd_elements.yaml",
            "traversal_results": data_dir / "P2_full_traversal.yaml",
            "coverage_report": data_dir / "P2_coverage_report.yaml",
        }

        for source_name, source_file in source_files.items():
            if source_file.exists():
                sources[source_name] = _safe_load_yaml_unique(source_file) or {}

        # Validate minimum sources
        if "critical_track" not in sources:
            result["error"] = "P2_dfd_elements.yaml not found. Complete Critical Track (P2.1-P2.5) first."
            return result

        # Aggregate data flows
        critical_data = sources.get("critical_track", {})
        traversal_data = sources.get("traversal_results", {})
        coverage_data = sources.get("coverage_report", {})

        # Merge DFD elements (including traversal interfaces and call_flows)
        aggregated_elements = {
            "external_interactors": [],
            "processes": [],
            "data_stores": [],
            "data_flows": [],
            "interfaces": [],
            "call_flows": [],
            "trust_boundaries": [],
        }

        # Add from critical track (support nested dfd_elements wrapper)
        critical_elements_root = critical_data.get("dfd_elements", critical_data) if isinstance(critical_data, dict) else {}
        if not isinstance(critical_elements_root, dict):
            critical_elements_root = {}
        for element_type in aggregated_elements.keys():
            critical_elements = critical_elements_root.get(element_type)
            if critical_elements is None and isinstance(critical_data, dict):
                critical_elements = critical_data.get(element_type, [])
            if isinstance(critical_elements, list):
                for elem in critical_elements:
                    if isinstance(elem, dict):
                        elem_copy = dict(elem)
                        elem_copy["source"] = "critical_track"
                        aggregated_elements[element_type].append(elem_copy)

        # Add from traversal results (support merged_elements from p2_merge_traversal_results & discovered_elements)
        traversal_elements = traversal_data.get("merged_elements") or traversal_data.get("discovered_elements", {})
        for element_type in aggregated_elements.keys():
            existing_ids = {e.get("id") for e in aggregated_elements[element_type]}
            trav_elements = traversal_elements.get(element_type, [])
            if isinstance(trav_elements, list):
                for elem in trav_elements:
                    if elem.get("id") not in existing_ids:
                        elem["source"] = "traversal_track"
                        aggregated_elements[element_type].append(elem)

        # Calculate final coverage (cap at 100% and require PASS coverage status with zero gaps)
        final_coverage = min(100.0, float(coverage_data.get("coverage_percentage", 0) or 0))
        cov_status_ok = True
        if coverage_data:
            cov_status_ok = (
                str(coverage_data.get("overall_status", "")).upper() == "PASS"
                and not coverage_data.get("gaps")
            )
        else:
            # Estimate coverage from sources
            total_modules = critical_data.get("module_count", 0)
            analyzed_modules = len(set(
                e.get("module_id") for elements in aggregated_elements.values()
                for e in elements if e.get("module_id")
            ))
            final_coverage = min(100.0, (analyzed_modules / total_modules * 100)) if total_modules > 0 else 0.0
            cov_status_ok = final_coverage >= 100.0

        ready_for_p3 = (final_coverage >= 100.0) and cov_status_ok

        # Build aggregated output
        now = datetime.now().isoformat()
        aggregated_output = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id or "default",
            "aggregated_at": now,
            "sources_merged": list(sources.keys()),
            "elements": aggregated_elements,
            "element_counts": {
                element_type: len(elements)
                for element_type, elements in aggregated_elements.items()
            },
            "coverage": {
                "final_percentage": round(final_coverage, 2),
                "is_complete": ready_for_p3,
                "overall_status": coverage_data.get("overall_status", "UNKNOWN") if coverage_data else "ESTIMATED",
                "critical_track_contribution": sum(
                    1 for elements in aggregated_elements.values()
                    for e in elements
                    if (e.get("discovery_track") or e.get("track") or (e.get("source") if e.get("source") in ("critical_track", "traversal_track") else None)) == "critical_track"
                ),
                "traversal_track_contribution": sum(
                    1 for elements in aggregated_elements.values()
                    for e in elements
                    if (e.get("discovery_track") or e.get("track") or (e.get("source") if e.get("source") in ("critical_track", "traversal_track") else None)) == "traversal_track"
                ),
            },
            "iteration_history": traversal_data.get("iteration_history", []),
            "ready_for_p3": ready_for_p3,
        }

        # Write final aggregated file atomically under file lock
        output_file = data_dir / "P2_final_aggregated.yaml"
        with _file_lock(output_file):
            _atomic_dump_yaml(output_file, aggregated_output, sort_keys=False)

        result["status"] = "success"
        result["aggregation_complete"] = True
        result["output_file"] = str(output_file)
        result["element_counts"] = aggregated_output["element_counts"]
        result["final_coverage"] = aggregated_output["coverage"]["final_percentage"]
        result["ready_for_p3"] = aggregated_output["ready_for_p3"]

        if not aggregated_output["ready_for_p3"]:
            result["warning"] = f"Coverage is {final_coverage:.1f}%. Need 100% before proceeding to P3."
            result["next_action"] = "p2_gap_analysis"

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["error"] = str(e)

    return result


# ============================================================================
# P2 Gap Task Dispatch (P2-GAP-02 fix)
# ============================================================================

def p2_dispatch_gap_tasks(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P2.T.4: Dispatch gap remediation tasks for uncovered modules/entry points.

    This function reads P2_gap_tasks.yaml and creates actionable task assignments
    for Claude to analyze the uncovered components.

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with dispatched tasks and next action
    """
    result = {
        "command": "p2_dispatch_gap_tasks",
        "status": "error",
        "tasks_dispatched": 0,
        "dispatched_tasks": [],
    }

    try:
        data_dir = get_phase_data_dir(project_root, session_id)
        if not data_dir.exists():
            result["error"] = f"Data directory not found: {data_dir}"
            return result

        # Load gap analysis results
        gap_file = data_dir / "P2_gap_tasks.yaml"
        if not gap_file.exists():
            result["error"] = "P2_gap_tasks.yaml not found. Run --p2-gap-analysis first."
            return result

        gap_data = _safe_load_yaml_unique(gap_file) or {}

        # Respect HALTED state in P2_coverage_report.yaml or P2_gap_tasks.yaml
        cov_file = data_dir / "P2_coverage_report.yaml"
        cov_status = ""
        if cov_file.exists() and not cov_file.is_symlink():
            cov_doc = _safe_load_yaml_unique(cov_file) or {}
            cov_status = str(cov_doc.get("overall_status", "")).upper()

        remediation_tasks = gap_data.get("remediation_tasks", [])
        iteration_status = gap_data.get("iteration_status", {})
        current_iteration = int(iteration_status.get("current", iteration_status.get("iteration_number", 1)) or 1)

        if not remediation_tasks and cov_status != "HALTED":
            result["status"] = "success"
            result["message"] = "No gap tasks to dispatch. Coverage is complete."
            result["next_action"] = "p2_final_aggregation"
            return result

        # Check iteration limit and HALTED guard (iteration 3 halt prohibits round-4 dispatch)
        if cov_status == "HALTED" or current_iteration >= 3 or any(
            isinstance(t, dict) and int(t.get("iteration_number", 1) or 1) > 3 for t in remediation_tasks
        ):
            result["status"] = "HALTED"
            result["overall_status"] = "HALTED"
            result["user_decision_required"] = True
            result["error"] = "Maximum iterations (3) reached (HALTED). Manual intervention required."
            result["unresolved_tasks"] = remediation_tasks
            return result

        # Dispatch tasks with priority ordering
        # Priority: uncovered_module > uncovered_entry_point > incomplete_data_flow
        priority_order = {
            "uncovered_module": 1,
            "uncovered_entry_point": 2,
            "incomplete_data_flow": 3,
        }

        sorted_tasks = sorted(
            remediation_tasks,
            key=lambda t: priority_order.get(t.get("type", ""), 99)
        )

        dispatched = []
        for task in sorted_tasks:
            dispatch_item = {
                "task_id": task.get("id", f"TASK-{len(dispatched)+1}"),
                "type": task.get("type"),
                "target": task.get("target"),
                "priority": priority_order.get(task.get("type", ""), 99),
                "iteration": current_iteration,
                "instructions": _generate_task_instructions(task),
                "expected_output": _get_expected_output_format(task),
            }
            dispatched.append(dispatch_item)

        # Write dispatched tasks
        dispatch_output = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id or "default",
            "dispatched_at": datetime.now().isoformat(),
            "iteration": current_iteration,
            "tasks": dispatched,
            "total_tasks": len(dispatched),
            "next_action": "execute_tasks_then_merge",
        }

        output_file = data_dir / "P2_dispatched_tasks.yaml"
        with _file_lock(output_file):
            _atomic_dump_yaml(output_file, dispatch_output, sort_keys=False)

        result["status"] = "success"
        result["tasks_dispatched"] = len(dispatched)
        result["dispatched_tasks"] = dispatched
        result["output_file"] = str(output_file)
        result["iteration"] = current_iteration
        result["next_action"] = "Claude should analyze each task and update P2_full_traversal.yaml"

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["error"] = str(e)

    return result


def _generate_task_instructions(task: Dict) -> str:
    """Generate human-readable instructions for a gap task."""
    task_type = task.get("type", "unknown")
    target = task.get("target", "unknown")

    if task_type == "uncovered_module":
        return f"""Analyze module '{target}':
1. Read all source files in the module directory
2. Identify all entry points (API endpoints, handlers, etc.)
3. Trace data flows within the module
4. Document data stores accessed
5. Identify trust boundary crossings
Output: Add discovered elements to P2_full_traversal.yaml"""

    elif task_type == "uncovered_entry_point":
        return f"""Analyze entry point '{target}':
1. Locate the entry point handler
2. Trace the data flow from input to output
3. Identify all processes and data stores involved
4. Document any external system interactions
Output: Add data flow to P2_full_traversal.yaml"""

    elif task_type == "incomplete_data_flow":
        return f"""Complete data flow for '{target}':
1. Find the incomplete data flow
2. Trace to termination (data store, external system, or response)
3. Document all intermediate processes
Output: Update the data flow in P2_full_traversal.yaml"""

    else:
        return f"Analyze '{target}' and document findings"


def _get_expected_output_format(task: Dict) -> Dict:
    """Get expected output format for a gap task."""
    task_type = task.get("type", "unknown")

    if task_type == "uncovered_module":
        return {
            "processes": [{"id": "P-xxx", "name": "...", "module_id": "..."}],
            "data_flows": [{"id": "DF-xxx", "source": "...", "target": "..."}],
            "data_stores": [{"id": "DS-xxx", "name": "...", "type": "..."}],
        }
    elif task_type == "uncovered_entry_point":
        return {
            "data_flows": [{"id": "DF-xxx", "source": "EI-xxx", "target": "P-xxx"}],
        }
    elif task_type == "incomplete_data_flow":
        return {
            "updated_data_flow": {"id": "DF-xxx", "complete": True, "termination": "..."},
        }
    else:
        return {"elements": []}


# ============================================================================
# P1.1 Conditional Execution Check (P1-GAP-05 fix)
# ============================================================================

def p1_check_doc_analysis_required(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P1.1: Check if documentation analysis is required based on quality_grade.

    Decision Gate:
    - quality_grade == "none" (score < 10): Skip P1.1
    - quality_grade == "low" (score 10-39): Execute P1.1 (README only)
    - quality_grade == "medium" (score 40-69): Execute P1.1 (standard)
    - quality_grade == "high" (score >= 70): Execute P1.1 (full)

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with decision and reasoning
    """
    result = {
        "command": "p1_check_doc_analysis",
        "status": "success",
        "p1_1_required": False,
        "quality_grade": "none",
        "quality_score": 0,
        "analysis_scope": None,
        "reasoning": None,
    }

    try:
        # Get data directory
        data_dir = get_phase_data_dir(project_root, session_id)

        # Check for P1_static_discovery.yaml which contains documentation analysis
        static_discovery_file = data_dir / "P1_static_discovery.yaml"
        if not static_discovery_file.exists():
            result["error"] = "P1_static_discovery.yaml not found. Run module_discovery.py --p1-discovery first."
            result["status"] = "error"
            return result

        static_data = _safe_load_yaml_unique(static_discovery_file)

        # Extract documentation quality info
        documentation = static_data.get("documentation", {})
        quality_grade = documentation.get("quality_grade", "none")
        quality_score = documentation.get("quality_score", 0)

        result["quality_grade"] = quality_grade
        result["quality_score"] = quality_score

        # Decision logic
        if quality_grade == "none" or quality_score < 10:
            result["p1_1_required"] = False
            result["analysis_scope"] = None
            result["reasoning"] = "Documentation quality is too low (score < 10). Skip P1.1 and proceed to P1.2."
        elif quality_grade == "low" or quality_score < 40:
            result["p1_1_required"] = True
            result["analysis_scope"] = "readme_only"
            result["reasoning"] = "Low documentation quality (score 10-39). Execute P1.1 with README focus only."
        elif quality_grade == "medium" or quality_score < 70:
            result["p1_1_required"] = True
            result["analysis_scope"] = "standard"
            result["reasoning"] = "Medium documentation quality (score 40-69). Execute P1.1 with standard scope."
        else:
            result["p1_1_required"] = True
            result["analysis_scope"] = "full"
            result["reasoning"] = "High documentation quality (score >= 70). Execute P1.1 with full scope."

        # Add doc priority list if analysis required
        if result["p1_1_required"]:
            result["doc_priority_order"] = documentation.get("doc_priority_order", [])[:10]

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["status"] = "error"
        result["error"] = str(e)

    return result


# ============================================================================
# P1 Three-Source Alignment
# ============================================================================

def p1_source_alignment(project_root: str, session_id: Optional[str] = None) -> Dict:
    """
    P1.4: Validate three-source alignment for P1 discovery.

    Compares three sources:
      - Source A: Static Discovery (P1_static_discovery.yaml from module_discovery.py --p1-discovery)
      - Source B: Doc Inventory (documentation from module_discovery.py --doc-analysis)
      - Source C: LLM Synthesis (P1_project_context.yaml)

    Generates alignment report with:
      - Items found in all three sources (high confidence)
      - Items found in only two sources (medium confidence, review required)
      - Items found in only one source (low confidence, investigation required)

    Args:
        project_root: Project root directory
        session_id: Optional session ID

    Returns:
        Dict with alignment analysis and coverage confidence
    """
    result = {
        "command": "p1_source_alignment",
        "status": "error",
        "alignment_score": 0.0,
        "sources_found": [],
        "alignment_report": None,
    }

    try:
        # Get data directory
        data_dir = get_phase_data_dir(project_root, session_id)
        if not data_dir.exists():
            result["error"] = f"Data directory not found: {data_dir}"
            return result

        # Source A: P1_static_discovery.yaml (from module_discovery.py --p1-discovery --output-yaml)
        static_discovery_file = data_dir / "P1_static_discovery.yaml"
        static_data = None
        if static_discovery_file.exists():
            static_data = _safe_load_yaml_unique(static_discovery_file)
            result["sources_found"].append("static_discovery")

        # Source B: Extract doc info from P1_project_context.yaml documentation section
        # or from P1_doc_inventory.yaml if separate
        doc_inventory_file = data_dir / "P1_doc_inventory.yaml"
        doc_data = None
        if doc_inventory_file.exists():
            doc_data = _safe_load_yaml_unique(doc_inventory_file)
            result["sources_found"].append("doc_inventory")

        # Source C: P1_project_context.yaml (LLM synthesis)
        p1_file = data_dir / "P1_project_context.yaml"
        llm_data = None
        if p1_file.exists():
            llm_data = _safe_load_yaml_unique(p1_file)
            result["sources_found"].append("llm_synthesis")

        # Check minimum sources
        sources_count = len(result["sources_found"])
        if sources_count < 2:
            result["error"] = f"Insufficient sources for alignment. Found: {result['sources_found']}. Need at least 2."
            result["recommendation"] = "Run module_discovery.py --p1-discovery --output-yaml first"
            return result

        # Extract comparable items from each source
        alignment_items = {
            "entry_points": {"source_a": set(), "source_b": set(), "source_c": set()},
            "modules": {"source_a": set(), "source_b": set(), "source_c": set()},
            "frameworks": {"source_a": set(), "source_b": set(), "source_c": set()},
            "api_routes": {"source_a": set(), "source_b": set(), "source_c": set()},
        }

        # Extract from Source A (static discovery)
        if static_data:
            p1_discovery = static_data.get("p1_discovery", static_data)

            # Extract routes
            layer1_routes = p1_discovery.get("layer1_deterministic", {}).get("routes", {})
            for route in layer1_routes.get("discoveries", []):
                alignment_items["api_routes"]["source_a"].add(route.get("path", ""))

            # Extract frameworks
            summary = p1_discovery.get("summary", {})
            for fw in summary.get("frameworks_detected", []):
                alignment_items["frameworks"]["source_a"].add(fw)

            # Extract directories as module indicators
            layer2_dirs = p1_discovery.get("layer2_heuristic", {}).get("directories", {})
            for disc in layer2_dirs.get("discoveries", []):
                alignment_items["modules"]["source_a"].add(disc.get("directory", ""))

        # Extract from Source B (doc inventory)
        if doc_data:
            doc_info = doc_data.get("documentation", doc_data)

            # Extract API docs
            api_docs = doc_info.get("files", {}).get("api_docs", [])
            for api_doc in api_docs:
                if isinstance(api_doc, str):
                    alignment_items["api_routes"]["source_b"].add(api_doc)

        # Extract from Source C (LLM synthesis)
        if llm_data:
            # Entry points
            ep_inventory = llm_data.get("entry_point_inventory", {})
            for ep in ep_inventory.get("entry_points", []):
                ep_path = ep.get("path", ep.get("name", ""))
                if ep_path:
                    alignment_items["entry_points"]["source_c"].add(ep_path)

            # Modules
            mod_inventory = llm_data.get("module_inventory", {})
            for mod in mod_inventory.get("modules", []):
                mod_path = mod.get("path", mod.get("name", ""))
                if mod_path:
                    alignment_items["modules"]["source_c"].add(mod_path)

            # Frameworks from tech stack
            tech_stack = llm_data.get("tech_stack", {})
            frameworks = tech_stack.get("frameworks", [])
            for fw in frameworks:
                if isinstance(fw, str):
                    alignment_items["frameworks"]["source_c"].add(fw)
                elif isinstance(fw, dict):
                    alignment_items["frameworks"]["source_c"].add(fw.get("name", ""))

        # Calculate alignment for each category
        alignment_analysis = {}
        total_score = 0.0
        category_count = 0

        for category, sources in alignment_items.items():
            a = sources["source_a"]
            b = sources["source_b"]
            c = sources["source_c"]

            # Union of all items
            all_items = a | b | c
            if not all_items:
                continue

            # Items in all three
            in_all_three = a & b & c
            # Items in exactly two
            in_two_ab = (a & b) - c
            in_two_ac = (a & c) - b
            in_two_bc = (b & c) - a
            in_two = in_two_ab | in_two_ac | in_two_bc
            # Items in only one
            only_a = a - b - c
            only_b = b - a - c
            only_c = c - a - b

            # Calculate category score
            # 3-source items: 1.0, 2-source items: 0.7, 1-source items: 0.3
            if all_items:
                weighted_score = (
                    len(in_all_three) * 1.0 +
                    len(in_two) * 0.7 +
                    len(only_a | only_b | only_c) * 0.3
                ) / len(all_items)
            else:
                weighted_score = 0.0

            total_score += weighted_score
            category_count += 1

            alignment_analysis[category] = {
                "total_items": len(all_items),
                "in_all_three_sources": list(in_all_three)[:20],
                "in_two_sources": list(in_two)[:20],
                "only_in_static": list(only_a)[:10],
                "only_in_docs": list(only_b)[:10],
                "only_in_llm": list(only_c)[:10],
                "category_score": round(weighted_score, 3),
                "needs_review": len(only_a) + len(only_b) + len(only_c) > 0,
            }

        # Overall alignment score
        overall_score = total_score / category_count if category_count > 0 else 0.0

        # Build alignment report
        now = datetime.now().isoformat()
        alignment_report = {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id or "default",
            "analyzed_at": now,
            "sources_analyzed": result["sources_found"],
            "overall_alignment_score": round(overall_score, 3),
            "alignment_by_category": alignment_analysis,
            "recommendation": (
                "HIGH_CONFIDENCE" if overall_score >= 0.85
                else "MEDIUM_CONFIDENCE_REVIEW_RECOMMENDED" if overall_score >= 0.70
                else "LOW_CONFIDENCE_INVESTIGATION_REQUIRED"
            ),
        }

        # Write alignment report atomically under lock
        output_file = data_dir / "P1_source_alignment.yaml"
        with _file_lock(output_file):
            _atomic_dump_yaml(output_file, alignment_report, sort_keys=False)

        result["status"] = "success"
        result["alignment_score"] = round(overall_score, 3)
        result["alignment_report"] = alignment_report
        result["output_file"] = str(output_file)

        if overall_score < 0.70:
            result["warning"] = "Low alignment score. Review single-source items before proceeding."

    except (KeyError, TypeError, AttributeError, ValueError, ZeroDivisionError, yaml.YAMLError, IOError) as e:
        result["error"] = str(e)

    return result


# ============================================================================
# Main CLI
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Phase data manager for STRIDE threat modeling workflow",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    # Session Management (Multi-Version)
    python phase_data.py --init --project "OPEN-WEBUI" --path /path/to/project
    python phase_data.py --init --project "OPEN-WEBUI" --force   # Force new session
    python phase_data.py --check-session --root /path/to/project
    python phase_data.py --resume --root /path/to/project
    python phase_data.py --resume --session-id OPEN-WEBUI-20260129_150000
    python phase_data.py --list-sessions --root /path/to/project
    python phase_data.py --migrate-session --root /path/to/project

    # Extract YAML blocks from Markdown (Option C - Primary)
    python phase_data.py --extract P1-PROJECT-UNDERSTANDING.md --phase 1 --root /path/to/project

    # Query phase data
    python phase_data.py --query --phase 1 --summary --root /path/to/project
    python phase_data.py --query --phase 1 --type entry_points --root /path/to/project
    python phase_data.py --query --phase 2 --element P-001 --root /path/to/project
    python phase_data.py --query --threats-for-element P-013 --root /path/to/project
    python phase_data.py --query --phase 1 --session-id OPEN-WEBUI-20260129_150000

    # Validate phase completion
    python phase_data.py --validate --phase 1 --root /path/to/project
    python phase_data.py --validate --phase 2 --root /path/to/project

    # Checkpoint validations (CP1/CP2/CP3)
    python phase_data.py --validate-cp1 --root /path/to/project
    python phase_data.py --validate-cp2 --root /path/to/project
    python phase_data.py --validate-cp3 --root /path/to/project
    python phase_data.py --validate-all-cp --root /path/to/project

    # ID format validation
    python phase_data.py --validate-ids --phase 5 --root /path/to/project

    # Workflow validation
    python phase_data.py --validate-workflow --root /path/to/project

    # Phase End Protocol (extract + validate + summary in one step)
    python phase_data.py --phase-end --phase 1 --root /path/to/project
    python phase_data.py --phase-end --phase 2 --file P2-DFD-ANALYSIS.md --root /path/to/project
    python phase_data.py --phase-end --phase 5 --session-id OPEN-WEBUI-20260129_150000 --root .

    # Backward compatibility (direct markdown parsing)
    python phase_data.py --validate-cp1 --markdown-mode --root /path/to/project

    # Store JSON directly (Option B - Backup)
    python phase_data.py --store --phase 5 --input-json threats.json --root /path/to/project

    # Cross-phase aggregation
    python phase_data.py --aggregate --phases 1,2,5 --format summary --root /path/to/project

    # P2 Full Traversal Enhancement
    python phase_data.py --p2-extract-tasks --root /path/to/project
    python phase_data.py --p2-merge-traversal --root /path/to/project
    python phase_data.py --p2-validate-coverage --root /path/to/project
    python phase_data.py --p2-gap-analysis --root /path/to/project

    # P1 Three-Source Alignment
    python phase_data.py --p1-source-alignment --root /path/to/project
        """
    )

    # Command modes
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--init",
        action="store_true",
        help="Initialize session (creates new multi-version session)"
    )
    mode_group.add_argument(
        "--check-session",
        action="store_true",
        help="Check for incomplete sessions"
    )
    mode_group.add_argument(
        "--resume",
        action="store_true",
        help="Resume most recent incomplete session"
    )
    mode_group.add_argument(
        "--list-sessions",
        action="store_true",
        help="List all sessions for the project"
    )
    mode_group.add_argument(
        "--migrate-session",
        action="store_true",
        help="Migrate legacy single-file session to new multi-version structure"
    )
    mode_group.add_argument(
        "--extract",
        metavar="FILE",
        help="Extract YAML blocks from Markdown file (Option C)"
    )
    mode_group.add_argument(
        "--store",
        action="store_true",
        help="Store JSON input directly (Option B)"
    )
    mode_group.add_argument(
        "--query",
        action="store_true",
        help="Query phase data"
    )
    mode_group.add_argument(
        "--validate",
        action="store_true",
        help="Validate phase completion"
    )
    mode_group.add_argument(
        "--aggregate",
        action="store_true",
        help="Aggregate multiple phases"
    )
    mode_group.add_argument(
        "--status",
        action="store_true",
        help="Show session status"
    )
    mode_group.add_argument(
        "--validate-cp1",
        action="store_true",
        help="CP1: Validate P5→P6 threat count conservation"
    )
    mode_group.add_argument(
        "--validate-cp2",
        action="store_true",
        help="CP2: Validate VR threat_refs completeness"
    )
    mode_group.add_argument(
        "--validate-cp3",
        action="store_true",
        help="CP3: Validate P6→Reports VR count conservation"
    )
    mode_group.add_argument(
        "--validate-all-cp",
        action="store_true",
        help="Execute all checkpoint validations (CP1+CP2+CP3)"
    )
    mode_group.add_argument(
        "--validate-ids",
        action="store_true",
        help="Validate ID formats in a phase"
    )
    mode_group.add_argument(
        "--validate-workflow",
        action="store_true",
        help="Validate complete workflow integrity"
    )
    mode_group.add_argument(
        "--phase-end",
        action="store_true",
        help="Execute Phase End Protocol: extract + validate + summary for phase handoff"
    )

    # P2 Full Traversal Commands
    mode_group.add_argument(
        "--p2-extract-tasks",
        action="store_true",
        help="P2.0: Extract traversal tasks from P1 data for sub-agent dispatch"
    )
    mode_group.add_argument(
        "--p2-merge-traversal",
        action="store_true",
        help="P2.T.2: Merge all P2_traverse_{NNN}.yaml files into P2_full_traversal.yaml"
    )
    mode_group.add_argument(
        "--p2-validate-coverage",
        action="store_true",
        help="P2.T.3: Validate 100%% coverage and generate coverage report"
    )
    mode_group.add_argument(
        "--p2-gap-analysis",
        action="store_true",
        help="P2.T.3: Identify gaps and generate remediation tasks (called when coverage < 100%%)"
    )
    mode_group.add_argument(
        "--p2-final-aggregation",
        action="store_true",
        help="P2.F: Final aggregation of Critical Track + Full Traversal Track outputs"
    )
    mode_group.add_argument(
        "--p2-dispatch-gap-tasks",
        action="store_true",
        help="P2.T.3b: Dispatch gap remediation tasks to sub-agents"
    )

    # P1 Source Alignment Command
    mode_group.add_argument(
        "--p1-source-alignment",
        action="store_true",
        help="P1.4: Validate three-source alignment (Static Discovery, Doc Inventory, LLM Synthesis)"
    )

    # P1.1 Conditional Execution Check (P1-GAP-05 fix)
    mode_group.add_argument(
        "--p1-check-doc-analysis",
        action="store_true",
        help="P1.1: Check if documentation analysis is required based on quality_grade"
    )

    # End-to-End Coverage Verification Commands
    mode_group.add_argument(
        "--verify-p4-coverage",
        action="store_true",
        help="Verify P4 coverage of P1 modules and P2 data flows"
    )
    mode_group.add_argument(
        "--verify-p5-coverage",
        action="store_true",
        help="Verify P5 STRIDE coverage of ALL P2 DFD elements"
    )
    mode_group.add_argument(
        "--verify-p6-coverage",
        action="store_true",
        help="Verify P6 coverage of ALL P1-P5 findings with count conservation"
    )
    mode_group.add_argument(
        "--verify-p8-coverage",
        action="store_true",
        help="Verify P8 penetration test coverage of P6 attack paths/chains"
    )
    mode_group.add_argument(
        "--verify-all-coverage",
        action="store_true",
        help="Execute all end-to-end coverage verifications"
    )
    mode_group.add_argument(
        "--reopen",
        action="store_true",
        help="Reopen phase K..8 (and T-09) safely under unified meta->session->queue locks"
    )
    mode_group.add_argument(
        "--p8r-open",
        action="store_true",
        help="Idempotently open/resume optional T-09 P8R task after P1..P8 complete"
    )
    mode_group.add_argument(
        "--p8r-finalize",
        action="store_true",
        help="Validate P8R_manifest.yaml and finalize session status to completed"
    )

    # Common arguments
    parser.add_argument(
        "--root", "-r",
        metavar="PATH",
        default=".",
        help="Project root directory (default: current directory)"
    )
    parser.add_argument(
        "--phase", "-p",
        type=int,
        choices=range(1, 9),
        help="Phase number (1-8)"
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output"
    )

    # Init arguments
    parser.add_argument(
        "--project",
        metavar="NAME",
        help="Project name (for --init)"
    )
    parser.add_argument(
        "--path",
        metavar="PATH",
        help="Project path (for --init)"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force action (e.g., create new session even with incomplete sessions)"
    )
    parser.add_argument(
        "--detailed",
        action="store_true",
        help="Seed detailed 9-task queue (P8 + P8R) when initializing a session"
    )

    # Session management arguments
    parser.add_argument(
        "--session-id",
        metavar="ID",
        help="Specific session ID (for --resume, --query, --extract, --phase-end)"
    )

    # Phase End Protocol arguments
    parser.add_argument(
        "--file", "-f",
        metavar="FILE",
        help="Markdown file for --phase-end (auto-detected if not provided)"
    )

    # Store arguments (Option B)
    parser.add_argument(
        "--input-json",
        metavar="FILE",
        help="JSON file to store (for --store)"
    )
    parser.add_argument(
        "--block",
        metavar="NAME",
        help="Block name for JSON storage"
    )

    # Query arguments
    parser.add_argument(
        "--type", "-t",
        metavar="TYPE",
        help="Query type (entry_points, modules, threats, etc.)"
    )
    parser.add_argument(
        "--element", "-e",
        metavar="ID",
        help="Element ID to query"
    )
    parser.add_argument(
        "--threats-for-element",
        metavar="ID",
        help="Query threats for specific element"
    )
    parser.add_argument(
        "--summary", "-s",
        action="store_true",
        help="Return summary instead of full data"
    )

    # Aggregate arguments
    parser.add_argument(
        "--phases",
        metavar="LIST",
        help="Comma-separated phase numbers (e.g., 1,2,5)"
    )
    parser.add_argument(
        "--format",
        choices=["summary", "full"],
        default="summary",
        help="Aggregation format"
    )

    # Validation mode argument
    parser.add_argument(
        "--markdown-mode",
        action="store_true",
        help="Use direct markdown parsing (backward compatible with validate_count_conservation.py)"
    )

    args = parser.parse_args()

    # L8: Validate --root directory exists (skip for --help which already exited)
    if not Path(args.root).is_dir():
        parser.error(f"--root directory does not exist: {args.root}")

    # Execute command
    result = None

    if args.init:
        if not args.project:
            parser.error("--init requires --project")
        project_path = args.path or args.root
        result = init_session(args.project, project_path, force=args.force, detailed=args.detailed)

    elif args.check_session:
        result = check_session(args.root)

    elif args.resume:
        result = resume_session(args.root, session_id=args.session_id)

    elif args.list_sessions:
        result = list_sessions(args.root)

    elif args.migrate_session:
        result = migrate_legacy_session(args.root)

    elif args.extract:
        if not args.phase:
            parser.error("--extract requires --phase")
        result = extract_from_markdown(
            args.extract,
            args.phase,
            args.root,
            session_id=args.session_id
        )

    elif args.store:
        if not args.phase or not args.input_json:
            parser.error("--store requires --phase and --input-json")
        result = store_json(args.input_json, args.phase, args.root, args.block, session_id=args.session_id)

    elif args.query:
        if args.threats_for_element:
            result = query_threats_for_element(args.threats_for_element, args.root, session_id=args.session_id)
        elif args.phase:
            result = query_phase(
                args.phase,
                args.root,
                query_type=args.type,
                element_id=args.element,
                block_name=args.block,
                summary=args.summary,
                session_id=args.session_id
            )
        else:
            parser.error("--query requires --phase or --threats-for-element")

    elif args.validate:
        if not args.phase:
            parser.error("--validate requires --phase")
        result = validate_phase(args.phase, args.root, session_id=args.session_id)

    elif args.aggregate:
        if not args.phases:
            parser.error("--aggregate requires --phases")
        phase_list = [int(p.strip()) for p in args.phases.split(",")]
        invalid = [p for p in phase_list if p < 1 or p > 8]
        if invalid:
            parser.error(f"--phases values must be 1-8, got invalid: {invalid}")
        result = aggregate_phases(phase_list, args.root, args.format, session_id=args.session_id)

    elif args.status:
        session = load_session(args.root, session_id=args.session_id)
        if session:
            result = {
                "status": "active",
                "session": session,
            }
        else:
            result = {
                "status": "no_session",
                "message": "No active session. Run --init to start.",
            }

    # Checkpoint validations
    elif args.validate_cp1:
        result = validate_cp1_threat_conservation(args.root, args.markdown_mode, session_id=args.session_id)

    elif args.validate_cp2:
        result = validate_cp2_vr_threat_refs(args.root, args.markdown_mode, session_id=args.session_id)

    elif args.validate_cp3:
        result = validate_cp3_report_conservation(args.root, session_id=args.session_id, markdown_mode=args.markdown_mode)

    elif args.validate_all_cp:
        result = validate_all_checkpoints(args.root, args.markdown_mode, session_id=args.session_id)

    elif args.validate_ids:
        if not args.phase:
            parser.error("--validate-ids requires --phase")
        result = validate_id_formats_in_phase(args.phase, args.root, session_id=args.session_id)

    elif args.validate_workflow:
        result = validate_workflow_complete(args.root, session_id=args.session_id)

    elif args.phase_end:
        if not args.phase:
            parser.error("--phase-end requires --phase")
        result = phase_end_protocol(
            args.phase,
            args.root,
            markdown_file=args.file,
            session_id=args.session_id
        )

    elif args.reopen:
        if not args.phase:
            parser.error("--reopen requires --phase")
        sdir = _safe_session_dir(args.root, args.session_id, require_exists=True) if args.session_id else get_current_session_dir(args.root)
        if not sdir and not args.session_id:
            last_sid = (_load_session_meta(args.root) or {}).get("last_completed")
            if last_sid:
                sdir = _safe_session_dir(args.root, last_sid, require_exists=True)
        if not sdir:
            parser.error("--reopen requires active session, completed session, or --session-id")
        tq_path = sdir / "task_queue.yaml"
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import task_state as _ts
        _ns = argparse.Namespace(phase=str(args.phase), id=None, root=args.root, session_id=sdir.name)
        _ts._reopen_coupled(tq_path, _ns)
        return

    elif args.p8r_open:
        sdir = _safe_session_dir(args.root, args.session_id, require_exists=True) if args.session_id else get_current_session_dir(args.root)
        if not sdir and not args.session_id:
            last_sid = (_load_session_meta(args.root) or {}).get("last_completed")
            if last_sid:
                sdir = _safe_session_dir(args.root, last_sid, require_exists=True)
        if not sdir:
            parser.error("--p8r-open requires active session, completed session, or --session-id")
        tq_path = sdir / "task_queue.yaml"
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import task_state as _ts
        _ns = argparse.Namespace(root=args.root, session_id=sdir.name)
        _ts._p8r_open_coupled(tq_path, _ns)
        return

    elif args.p8r_finalize:
        sdir = _safe_session_dir(args.root, args.session_id, require_exists=True) if args.session_id else get_current_session_dir(args.root)
        if not sdir and not args.session_id:
            last_sid = (_load_session_meta(args.root) or {}).get("last_completed")
            if last_sid:
                sdir = _safe_session_dir(args.root, last_sid, require_exists=True)
        target_sid = sdir.name if sdir else args.session_id
        result = finalize_p8r_session(args.root, session_id=target_sid)

    # P2 Full Traversal Commands
    elif args.p2_extract_tasks:
        result = p2_extract_traversal_tasks(args.root, session_id=args.session_id)

    elif args.p2_merge_traversal:
        result = p2_merge_traversal_results(args.root, session_id=args.session_id)

    elif args.p2_validate_coverage:
        result = p2_validate_coverage(args.root, session_id=args.session_id)

    elif args.p2_gap_analysis:
        result = p2_gap_analysis(args.root, session_id=args.session_id)

    elif args.p2_final_aggregation:
        result = p2_final_aggregation(args.root, session_id=args.session_id)

    elif args.p2_dispatch_gap_tasks:
        result = p2_dispatch_gap_tasks(args.root, session_id=args.session_id)

    elif args.p1_source_alignment:
        result = p1_source_alignment(args.root, session_id=args.session_id)

    elif args.p1_check_doc_analysis:
        result = p1_check_doc_analysis_required(args.root, session_id=args.session_id)

    # End-to-End Coverage Verification Commands
    elif args.verify_p4_coverage:
        result = verify_p4_coverage(args.root, session_id=args.session_id)

    elif args.verify_p5_coverage:
        result = verify_p5_element_coverage(args.root, session_id=args.session_id)

    elif args.verify_p6_coverage:
        result = verify_p6_findings_coverage(args.root, session_id=args.session_id)

    elif args.verify_p8_coverage:
        result = verify_p8_attack_coverage(args.root, session_id=args.session_id)

    elif args.verify_all_coverage:
        result = verify_all_coverage(args.root, session_id=args.session_id)

    # F10: Normalize error response — ensure both status fields present
    if result:
        if "error" in result and "status" not in result and "overall_status" not in result:
            result["status"] = "error"
            result["overall_status"] = "error"
        elif "overall_status" in result and "status" not in result:
            result["status"] = result["overall_status"]
        elif "status" in result and "overall_status" not in result:
            result["overall_status"] = result["status"]

    # Output JSON
    if result:
        if args.pretty:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(json.dumps(result, ensure_ascii=False))

        # Exit code per WORKFLOW.md contract (F3 fix)
        status = result.get("overall_status") or result.get("status", "")
        status_lower = status.lower() if isinstance(status, str) else ""
        if status_lower in ("error", "blocking", "fail", "blocked", "halted"):
            sys.exit(1)
        elif status_lower in ("warning", "warn"):
            sys.exit(2)


if __name__ == "__main__":
    main()
