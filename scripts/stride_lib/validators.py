# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Phase validation constants, extractors, and CP2/CP3 conservation helpers."""

import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from stride_lib.io_safe import _safe_read_bytes, _unwrap_blocks

PROSE_FALLBACK_REMOVED = True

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

FINAL_REPORTS = [
    "RISK-INVENTORY",
    "RISK-ASSESSMENT-REPORT",
    "MITIGATION-MEASURES",
    "PENETRATION-TEST-PLAN",
]

_VR_PATTERN = re.compile(r"\b(VR-\d{3,})\b")
_GAP_PATTERN = re.compile(r"\b(GAP-\d{3,})\b")


def collect_gap_refs_from_risk(risk: Dict) -> Set[str]:
    """Aggregate GAP-* identifiers from both gap_refs/gaps and finding_refs/findings on a VR entry."""
    found: Set[str] = set()
    if not isinstance(risk, dict):
        return found
    for key in ("gap_refs", "gaps", "finding_refs", "findings"):
        val = risk.get(key)
        if isinstance(val, list):
            for item in val:
                s = str(item).strip()
                if s.startswith("GAP-") or _GAP_PATTERN.match(s):
                    found.add(s)
        elif isinstance(val, str):
            s = val.strip()
            if s.startswith("GAP-") or _GAP_PATTERN.match(s):
                found.add(s)
    return found


def extract_threat_ids_from_phase_data(phase5_data: Dict) -> Tuple[int, List[str]]:
    """Extract threat IDs from phase 5 structured data."""
    if not phase5_data:
        return 0, []

    blocks = _unwrap_blocks(phase5_data)
    threat_inventory = blocks.get("threat_inventory", {})
    threats = []

    if isinstance(threat_inventory, dict):
        threat_list = threat_inventory.get("threats", [])
        if isinstance(threat_list, list):
            for threat in threat_list:
                if isinstance(threat, dict):
                    threat_id = threat.get("id") or threat.get("threat_id")
                    if threat_id:
                        threats.append(threat_id)
        summary = threat_inventory.get("summary", {})
        declared_total = summary.get("total", len(threats))
    elif isinstance(threat_inventory, list):
        for threat in threat_inventory:
            if isinstance(threat, dict):
                threat_id = threat.get("id") or threat.get("threat_id")
                if threat_id:
                    threats.append(threat_id)
        declared_total = len(threats)
    else:
        declared_total = 0

    return declared_total, list(set(threats))


def extract_vr_mapping_from_phase_data(phase6_data: Dict) -> Dict[str, List[str]]:
    """Extract VR to threat_refs mapping from phase 6 data."""
    if not phase6_data:
        return {}

    blocks = _unwrap_blocks(phase6_data)
    validated_risks = blocks.get("validated_risks", {})
    vr_mapping = {}

    if isinstance(validated_risks, dict):
        risk_list = validated_risks.get("risk_details", validated_risks.get("risks", []))
    elif isinstance(validated_risks, list):
        risk_list = validated_risks
    else:
        risk_list = []

    for risk in risk_list:
        if isinstance(risk, dict):
            vr_id = risk.get("id") or risk.get("vr_id") or risk.get("risk_id")
            if vr_id:
                refs = risk.get("threat_refs") or risk.get("threat_ref") or risk.get("source_threats", [])
                if isinstance(refs, str):
                    refs = [refs]
                elif not isinstance(refs, list):
                    refs = []
                vr_mapping[vr_id] = list(set(refs))

    return vr_mapping


def extract_excluded_sets_from_p6(validated_risks: Any) -> Tuple[Set[str], Set[str], List[Dict]]:
    """Collect union of excluded_threats, excluded_findings, and threat_disposition.excluded."""
    excluded_threat_ids: Set[str] = set()
    excluded_all_ids: Set[str] = set()
    excluded_items: List[Dict] = []

    if not isinstance(validated_risks, dict):
        return excluded_threat_ids, excluded_all_ids, excluded_items

    def _consume(raw_items, treat_as_threat_bucket: bool = False) -> None:
        if not isinstance(raw_items, list):
            return
        for item in raw_items:
            if isinstance(item, dict):
                tid = str(item.get("id", item.get("threat_id", "")) or "").strip()
                if not tid:
                    continue
                excluded_items.append(item)
                excluded_all_ids.add(tid)
                src = str(item.get("source_phase", "") or "").upper()
                is_non_threat_finding = tid.startswith(("GAP-", "F-P1-", "F-P2-", "F-P3-")) or src in {"P1", "P2", "P3", "P4"}
                if treat_as_threat_bucket or src == "P5" or tid.startswith("T-") or not is_non_threat_finding:
                    excluded_threat_ids.add(tid)
            elif isinstance(item, str):
                tid = item.strip()
                if not tid:
                    continue
                excluded_items.append({"id": tid})
                excluded_all_ids.add(tid)
                is_non_threat_finding = tid.startswith(("GAP-", "F-P1-", "F-P2-", "F-P3-"))
                if treat_as_threat_bucket or tid.startswith("T-") or not is_non_threat_finding:
                    excluded_threat_ids.add(tid)

    _consume(validated_risks.get("excluded_threats"), treat_as_threat_bucket=True)
    _consume(validated_risks.get("excluded_findings"), treat_as_threat_bucket=False)
    threat_disposition = validated_risks.get("threat_disposition", {})
    if isinstance(threat_disposition, dict):
        _consume(threat_disposition.get("excluded"), treat_as_threat_bucket=True)

    return excluded_threat_ids, excluded_all_ids, excluded_items


def extract_excluded_from_phase_data(phase6_data: Dict) -> List[str]:
    """Extract excluded threat IDs from phase 6 data across all exclusion keys."""
    if not phase6_data:
        return []

    blocks = _unwrap_blocks(phase6_data)
    validated_risks = blocks.get("validated_risks", {})
    excluded_threats, _, _ = extract_excluded_sets_from_p6(validated_risks)
    return sorted(excluded_threats)


def extract_vr_ids_from_phase_data(phase6_data: Dict) -> List[str]:
    """Extract sorted list of unique VR IDs from phase 6 data."""
    vr_mapping = extract_vr_mapping_from_phase_data(phase6_data)
    return sorted(list(vr_mapping.keys()))


def _get_phase_data_fn(name: str, fallback: Optional[Callable] = None):
    mod = sys.modules.get("phase_data")
    if mod is None:
        main_mod = sys.modules.get("__main__")
        if main_mod is not None and str(getattr(main_mod, "__file__", "")).endswith("phase_data.py"):
            mod = main_mod
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    scripts_dir = str(Path(__file__).resolve().parent.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import phase_data
    return getattr(phase_data, name, fallback)


def validate_cp2_vr_threat_refs(
    project_root: str,
    markdown_mode: bool = False,
    session_id: Optional[str] = None,
) -> Dict:
    """CP2: Validate every VR has at least one threat_ref."""
    report_dir = Path(project_root) / "Risk_Assessment_Report"
    load_phase_data = _get_phase_data_fn("load_phase_data")
    ext_vr_md = _get_phase_data_fn("extract_vr_mapping_from_markdown")
    ext_t_md = _get_phase_data_fn("extract_threat_ids_from_markdown")

    p5_threats = []
    if markdown_mode:
        p6_file = None
        p5_file = None
        for f in report_dir.glob("**/*.md"):
            if f.is_symlink() or any(part.lower() in (".phase_working", "detailed", "archive", "archives") for part in f.parts):
                continue
            name = f.name.upper()
            if "P6" in name or "RISK-VALIDATION" in name:
                p6_file = f
            elif "P5" in name or "STRIDE-THREAT" in name:
                p5_file = f

        if not p6_file:
            return {
                "checkpoint": "CP2",
                "status": "WARN",
                "message": "P6 markdown file not found",
                "details": {"report_dir": str(report_dir)},
            }

        p6_content = _safe_read_bytes(p6_file, allowed_root=Path(project_root)).decode("utf-8")
        vr_mapping = ext_vr_md(p6_content)
        if p5_file:
            _, p5_threats = ext_t_md(_safe_read_bytes(p5_file, allowed_root=Path(project_root)).decode("utf-8"))
    else:
        p6_data = load_phase_data(6, project_root, session_id=session_id)

        if not p6_data:
            return {
                "checkpoint": "CP2",
                "status": "WARN",
                "message": "Phase 6 data not found. Run --extract on P6 markdown first.",
                "details": {"hint": "python phase_data.py --extract P6-RISK-VALIDATION.md --phase 6"},
            }

        vr_mapping = extract_vr_mapping_from_phase_data(p6_data)
        p5_data = load_phase_data(5, project_root, session_id=session_id)
        if p5_data:
            _, p5_threats = extract_threat_ids_from_phase_data(p5_data)

    empty_vrs = [vr for vr, refs in vr_mapping.items() if not refs]
    if not vr_mapping:
        return {"checkpoint": "CP2", "status": "WARN", "message": "No ValidatedRisk entries found", "details": {"vr_count": 0}}
    if empty_vrs:
        return {
            "checkpoint": "CP2",
            "status": "FAIL",
            "message": f"{len(empty_vrs)} VRs missing threat_refs: {empty_vrs}",
            "details": {"empty_vrs": empty_vrs, "total_vrs": len(vr_mapping)},
        }

    p5_set = set(p5_threats)
    unknown_refs = {}
    for vr, refs in vr_mapping.items():
        bad = sorted(r for r in refs if r not in p5_set)
        if bad:
            unknown_refs[vr] = bad
    if unknown_refs:
        return {
            "checkpoint": "CP2",
            "status": "FAIL",
            "message": f"VRs reference unknown P5 threat IDs: {list(unknown_refs.keys())[:5]}",
            "details": {"unknown_threat_refs": unknown_refs, "total_vrs": len(vr_mapping)},
        }

    return {
        "checkpoint": "CP2",
        "status": "PASS",
        "message": f"All {len(vr_mapping)} VRs have valid threat_refs",
        "details": {"vr_count": len(vr_mapping)},
    }


def validate_cp3_report_conservation(
    project_root: str,
    session_id: Optional[str] = None,
    markdown_mode: bool = False,
) -> Dict:
    """CP3: Validate P6 VR count equals each report's VR count."""
    report_dir = Path(project_root) / "Risk_Assessment_Report"
    load_phase_data = _get_phase_data_fn("load_phase_data")
    load_session = _get_phase_data_fn("load_session")
    ext_vr_ids_md = _get_phase_data_fn("extract_vr_ids_from_markdown")

    p6_data = load_phase_data(6, project_root, session_id=session_id)
    if p6_data:
        p6_vr_ids = extract_vr_ids_from_phase_data(p6_data)
    elif markdown_mode:
        p6_file = None
        for f in report_dir.glob("**/*.md"):
            if f.is_symlink() or any(part.lower() in (".phase_working", "detailed", "archive", "archives") for part in f.parts):
                continue
            name = f.name.upper()
            if "P6" in name or "RISK-VALIDATION" in name:
                p6_file = f
                break
        if not p6_file:
            return {"checkpoint": "CP3", "status": "WARN", "message": "P6 markdown file not found", "details": {"report_dir": str(report_dir)}}
        p6_content = _safe_read_bytes(p6_file, allowed_root=Path(project_root)).decode("utf-8")
        p6_vr_ids = ext_vr_ids_md(p6_content)
    else:
        return {
            "checkpoint": "CP3",
            "status": "WARN",
            "message": "P6 structured data not found (prose fallback disabled; extract P6 YAML or pass --markdown-mode)",
            "details": {"report_dir": str(report_dir)},
        }

    p6_vr_count = len(p6_vr_ids)
    report_counts = {}
    cp3_sess = load_session(project_root, session_id)
    cp3_proj = re.sub(r"[^A-Za-z0-9-]+", "-", str((cp3_sess or {}).get("project_name", "") or "").upper()).strip("-")

    for report_name in FINAL_REPORTS:
        report_info = {"file": None, "vr_ids": [], "count": 0, "found": False}
        rep_u = report_name.upper()
        for f in report_dir.glob("**/*.md"):
            if f.is_symlink() or any(part.lower() in (".phase_working", "detailed", "archive", "archives") for part in f.parts):
                continue
            fn_u = f.name.upper()
            if fn_u == f"{rep_u}.MD" or (bool(cp3_proj) and fn_u == f"{cp3_proj}-{rep_u}.MD") or (not cp3_proj and rep_u in fn_u):
                report_info["file"] = str(f)
                report_info["found"] = True
                try:
                    content = _safe_read_bytes(f, allowed_root=Path(project_root)).decode("utf-8")
                    matches = _VR_PATTERN.findall(content)
                    report_info["vr_ids"] = sorted(list(set(matches)))
                    report_info["count"] = len(report_info["vr_ids"])
                except (OSError, ValueError, UnicodeDecodeError) as e:
                    report_info["error"] = str(e)
                break
        report_counts[report_name] = report_info

    discrepancies = []
    missing_reports = []
    p6_set = set(p6_vr_ids)
    for report_name, info in report_counts.items():
        if not info["found"]:
            missing_reports.append(report_name)
            continue
        report_set = set(info["vr_ids"])
        missing_in_report = p6_set - report_set
        extra_in_report = report_set - p6_set
        if info["count"] != p6_vr_count or missing_in_report or extra_in_report:
            discrepancies.append({
                "report": report_name,
                "expected": p6_vr_count,
                "actual": info["count"],
                "missing": sorted(list(missing_in_report))[:5] if missing_in_report else [],
                "extra": sorted(list(extra_in_report))[:5] if extra_in_report else [],
            })

    details = {
        "p6_vr_count": p6_vr_count,
        "p6_vr_ids": p6_vr_ids[:10] if len(p6_vr_ids) > 10 else p6_vr_ids,
        "reports_checked": len(FINAL_REPORTS),
        "reports_found": len(FINAL_REPORTS) - len(missing_reports),
        "per_report_counts": {name: info["count"] for name, info in report_counts.items() if info["found"]},
    }
    if missing_reports:
        details["missing_reports"] = missing_reports
    if discrepancies:
        details["discrepancies"] = discrepancies

    if not p6_vr_ids:
        return {"checkpoint": "CP3", "status": "WARN", "message": "No VR IDs found in P6 - skipping CP3 validation", "details": details}
    if missing_reports and len(missing_reports) == len(FINAL_REPORTS):
        return {"checkpoint": "CP3", "status": "WARN", "message": "No final reports found - skipping CP3 validation", "details": details}
    if discrepancies:
        mismatch_reports = [d["report"] for d in discrepancies]
        return {"checkpoint": "CP3", "status": "FAIL", "message": f"CP3 FAIL: VR count mismatch in {mismatch_reports}. P6 has {p6_vr_count} VRs.", "details": details}
    if missing_reports:
        return {"checkpoint": "CP3", "status": "WARN", "message": f"CP3 PARTIAL: {len(FINAL_REPORTS) - len(missing_reports)} reports match, but missing: {missing_reports}", "details": details}
    return {"checkpoint": "CP3", "status": "PASS", "message": f"CP3 PASS: All {len(FINAL_REPORTS)} reports have {p6_vr_count} VRs matching P6", "details": details}
