#!/usr/bin/env python3
# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause

"""
STRIDE per Interaction Matrix Calculator.

Calculates applicable STRIDE threat categories based on DFD element types
following Microsoft Threat Modeling Tool methodology.

STRIDE per Interaction Matrix:
    Target Type          | Applicable Categories
    ---------------------|----------------------
    Process              | S, T, R, I, D, E (all)
    Data Store           | T, R, I, D
    Data Flow            | T, I, D
    External Interactor  | S, R (as source)

Usage:
    python stride_matrix.py --element process
    python stride_matrix.py --interaction process data_store
    python stride_matrix.py --generate-id S P1 001

Output: JSON format for integration with threat modeling workflow.
"""

import argparse
import json
import re
import sys
from typing import Dict, Optional, Union


# Element ID validation pattern
# Canonical hyphenated formats: P-001, DS-001, DF-001, EI-001, EP-API-001, TB-001
# Legacy/flexible formats: P001, P1, DS2, GW, API
# Forbidden: special characters (other than single interior hyphens), whitespace, empty
ELEMENT_ID_PATTERN = re.compile(r'^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*$')
THREAT_ELEMENT_ID_PATTERN = re.compile(
    r'^(?:(?:P|DS|DF|EI|TB)-\d{3}|EP-[A-Z0-9]+-\d{3}|[A-Za-z]+\d{1,4})$'
)

ELEMENT_TYPE_ALIASES = {
    "process": "process",
    "proc": "process",
    "datastore": "data_store",
    "data_store": "data_store",
    "store": "data_store",
    "dataflow": "data_flow",
    "data_flow": "data_flow",
    "flow": "data_flow",
    "externalinteractor": "external_interactor",
    "external_interactor": "external_interactor",
    "externalentity": "external_interactor",
    "external_entity": "external_interactor",
    "interactor": "external_interactor",
    "actor": "external_interactor",
    "user": "external_interactor",
}


def normalize_element_type(element_type: str) -> str:
    """Normalize CamelCase, compact, or hyphenated DFD element type names to canonical snake_case."""
    if not isinstance(element_type, str):
        return ""
    # Split CamelCase boundaries before lowercasing (e.g., DataStore -> data_store)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", element_type.strip())
    normalized = spaced.lower().replace("-", "_").replace(" ", "_")
    normalized = re.sub(r"_+", "_", normalized).strip("_")
    compact = normalized.replace("_", "")
    return ELEMENT_TYPE_ALIASES.get(normalized) or ELEMENT_TYPE_ALIASES.get(compact) or normalized


def validate_element_id(element_id: str) -> Optional[str]:
    """
    Validate element ID format.

    Canonical formats (per SKILL.md / data-model.yaml):
        - P-001, P-002 (Process)
        - DS-001, DS-002 (Data Store)
        - DF-001, DF-002 (Data Flow)
        - EI-001, EI-002 (External Interactor)
        - EP-API-001 (Entry Point)
        - TB-001, TB-002 (Trust Boundary)

    Legacy/flexible formats (backward compatible):
        - P001, P1, DS2, GW, API (alphanumeric identifiers)

    Forbidden:
        - Empty strings
        - Special characters (@, #, $, trailing/double hyphens, etc.)
        - Whitespace
        - Strings starting with numbers

    Args:
        element_id: The element ID to validate

    Returns:
        None if valid, error message string if invalid
    """
    if not element_id:
        return "Element ID cannot be empty"

    if not isinstance(element_id, str):
        return f"Element ID must be a string, got {type(element_id).__name__}"

    # Strip whitespace
    element_id = element_id.strip()

    if not element_id:
        return "Element ID cannot be empty or whitespace"

    # Check pattern: alphanumeric starting with letter, optional single interior hyphens
    if not ELEMENT_ID_PATTERN.match(element_id):
        return (
            f"Invalid element ID format: '{element_id}'. "
            f"Expected: e.g., P-001, DS-001, EP-API-001, or alphanumeric starting with letter (P1, DS001)"
        )

    return None  # Valid


# STRIDE per Interaction Matrix
# Based on Microsoft Threat Modeling Tool methodology
STRIDE_MATRIX = {
    "process": ["S", "T", "R", "I", "D", "E"],
    "data_store": ["T", "R", "I", "D"],
    "data_flow": ["T", "I", "D"],
    "external_interactor": ["S", "R"],  # As source
}

# STRIDE category details
STRIDE_CATEGORIES = {
    "S": {
        "code": "S",
        "name": "Spoofing",
        "full_name": "Spoofing Identity",
        "security_property": "Authentication",
        "question": "Can an attacker pretend to be someone or something else?",
    },
    "T": {
        "code": "T",
        "name": "Tampering",
        "full_name": "Tampering with Data",
        "security_property": "Integrity",
        "question": "Can an attacker modify data in transit or at rest?",
    },
    "R": {
        "code": "R",
        "name": "Repudiation",
        "full_name": "Repudiation",
        "security_property": "Non-repudiation",
        "question": "Can an attacker deny performing an action?",
    },
    "I": {
        "code": "I",
        "name": "Information Disclosure",
        "full_name": "Information Disclosure",
        "security_property": "Confidentiality",
        "question": "Can an attacker access data they shouldn't?",
    },
    "D": {
        "code": "D",
        "name": "Denial of Service",
        "full_name": "Denial of Service",
        "security_property": "Availability",
        "question": "Can an attacker prevent legitimate users from accessing the system?",
    },
    "E": {
        "code": "E",
        "name": "Elevation of Privilege",
        "full_name": "Elevation of Privilege",
        "security_property": "Authorization",
        "question": "Can an attacker gain more privileges than intended?",
    },
}


def get_applicable_stride(element_type: str) -> Dict:
    """Get applicable STRIDE categories for an element type."""
    element = normalize_element_type(element_type)

    if element not in STRIDE_MATRIX:
        return {"error": f"Invalid element type: {element_type}"}

    codes = STRIDE_MATRIX[element]

    return {
        "element_type": element.upper(),
        "applicable_stride": codes,
        "categories": [
            {
                "code": code,
                "name": STRIDE_CATEGORIES[code]["name"],
                "security_property": STRIDE_CATEGORIES[code]["security_property"],
                "question": STRIDE_CATEGORIES[code]["question"],
            }
            for code in codes
        ],
        "count": len(codes),
    }


def analyze_interaction(source: str, target: str) -> Dict:
    """Analyze STRIDE threats for a source-target interaction."""
    source = normalize_element_type(source)
    target = normalize_element_type(target)

    if source not in STRIDE_MATRIX:
        return {"error": f"Invalid source type: {source}"}
    if target not in STRIDE_MATRIX:
        return {"error": f"Invalid target type: {target}"}

    # Target determines base threats
    target_threats = set(STRIDE_MATRIX[target])

    # External interactor as source adds S, R
    if source == "external_interactor":
        target_threats.update(["S", "R"])

    threats = sorted(target_threats, key=lambda x: "STRIDE".index(x))

    return {
        "source": source.upper(),
        "target": target.upper(),
        "applicable_stride": threats,
        "categories": [
            {
                "code": code,
                "name": STRIDE_CATEGORIES[code]["name"],
                "question": STRIDE_CATEGORIES[code]["question"],
            }
            for code in threats
        ],
        "count": len(threats),
    }


def generate_threat_id(stride_code: str, element_id: str, sequence: Union[str, int]) -> Dict:
    """
    Generate a threat ID in TMT format.

    Args:
        stride_code: STRIDE category code (S, T, R, I, D, E)
        element_id: DFD element ID (e.g., P-001, EP-API-001, P001, P1, DS2)
        sequence: Threat sequence number in 1..999 (will be zero-padded to 3 digits)

    Returns:
        Dict with threat_id and metadata, or error dict if invalid input
    """
    if not isinstance(stride_code, str) or not stride_code.strip():
        return {"error": f"Invalid STRIDE code: {stride_code!r}"}
    stride_code = stride_code.strip().upper()

    # Validate STRIDE code
    if stride_code not in STRIDE_CATEGORIES:
        return {"error": f"Invalid STRIDE code: {stride_code}"}

    # Validate element ID format and strict threat-generation grammar (F-07)
    element_id_error = validate_element_id(element_id)
    if element_id_error:
        return {"error": element_id_error}
    element_id = element_id.strip().upper()
    if not THREAT_ELEMENT_ID_PATTERN.match(element_id):
        return {
            "error": (
                f"Element ID '{element_id}' lacks a valid component index for threat generation "
                "(expected e.g. P-001, EP-API-001, or P001)"
            )
        }

    # F-07: Validate strict integer sequence bounds 1..999 (reject 0 and >=1000)
    if isinstance(sequence, bool):
        return {"error": f"Sequence must be numeric, got: {sequence!r}"}
    seq_str = str(sequence).strip()
    if not seq_str.isascii() or not seq_str.isdigit():
        return {"error": f"Sequence must be ASCII digits in 1..999, got: {sequence!r}"}
    seq_num = int(seq_str)
    if seq_num < 1 or seq_num > 999:
        return {"error": f"Sequence out of range (must be 1..999), got: {seq_num}"}

    seq_padded = f"{seq_num:03d}"
    threat_id = f"T-{stride_code}-{element_id}-{seq_padded}"

    return {
        "threat_id": threat_id,
        "stride_code": stride_code,
        "stride_name": STRIDE_CATEGORIES[stride_code]["name"],
        "element_id": element_id,
        "sequence": seq_padded,
    }


def show_matrix() -> Dict:
    """Display the full STRIDE per Interaction matrix."""
    return {
        "stride_matrix": {
            element.upper(): codes
            for element, codes in STRIDE_MATRIX.items()
        },
        "stride_categories": {
            code: {
                "name": info["name"],
                "security_property": info["security_property"],
            }
            for code, info in STRIDE_CATEGORIES.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(
        description="STRIDE per Interaction matrix calculator for threat modeling",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    # Get applicable STRIDE for an element type
    python stride_matrix.py --element process
    python stride_matrix.py --element data_store

    # Analyze a source-target interaction
    python stride_matrix.py --interaction external_interactor process

    # Generate a threat ID
    python stride_matrix.py --generate-id S P1 001

    # Show full STRIDE matrix
    python stride_matrix.py --show-matrix
        """
    )

    parser.add_argument(
        "--element", "-e",
        type=normalize_element_type,
        choices=["process", "data_store", "data_flow", "external_interactor"],
        help="Get applicable STRIDE for element type"
    )

    parser.add_argument(
        "--interaction", "-i",
        nargs=2,
        metavar=("SOURCE", "TARGET"),
        help="Analyze source-target interaction"
    )

    parser.add_argument(
        "--generate-id", "-g",
        nargs=3,
        metavar=("STRIDE", "ELEMENT", "SEQ"),
        help="Generate threat ID (e.g., S P1 001)"
    )

    parser.add_argument(
        "--show-matrix", "-m",
        action="store_true",
        help="Display full STRIDE matrix"
    )

    parser.add_argument(
        "--pretty", "-p",
        action="store_true",
        help="Pretty-print JSON output"
    )

    args = parser.parse_args()

    # Execute query
    result = None

    if args.element:
        result = get_applicable_stride(args.element)
    elif args.interaction:
        result = analyze_interaction(args.interaction[0], args.interaction[1])
    elif args.generate_id:
        result = generate_threat_id(*args.generate_id)
    elif args.show_matrix:
        result = show_matrix()
    else:
        parser.print_help()
        sys.exit(1)

    # Output JSON
    if args.pretty:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(result, ensure_ascii=False))

    # SM-Q2 fix: Exit with error code if result contains error
    if result and isinstance(result, dict) and "error" in result:
        sys.exit(1)


if __name__ == "__main__":
    main()
