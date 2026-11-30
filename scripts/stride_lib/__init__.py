# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Modular shared core package unpacked under phase_data.py and task_state.py facades."""

from typing import Any, Dict, Optional, Tuple

__version__ = "3.3.0 (20261130b)"

# Shared mutable registries preserved by object identity across facades and callers
_PHASE_DATA_CACHE: Dict[str, Optional[Dict[str, Any]]] = {}
_LAST_EXTRACTED_CANONICAL_DIGEST: Dict[Tuple[str, int], Optional[str]] = {}
_VALIDATION_DATA_OVERRIDE: Dict[Tuple[str, Optional[str], int], Dict] = {}
