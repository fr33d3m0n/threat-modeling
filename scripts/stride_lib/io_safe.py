# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Safe path containment, bounded YAML loaders, atomic file writes, and cache eviction."""

import contextlib
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from stride_lib import _PHASE_DATA_CACHE

SCHEMA_VERSION = "3.3.0"
SESSION_SCHEMA_VERSION = "3.3.0"

MAX_YAML_BYTES = 10 * 1024 * 1024
MAX_YAML_ALIASES = 50
MAX_YAML_NODES = 100000
MAX_YAML_DEPTH = 64

_PHASE_META_KEYS = frozenset({
    "schema_version",
    "phase",
    "generated_at",
    "input_ref",
    "session_id",
    "extracted_at",
    "source_file",
    "last_updated",
})


class _SafeUniqueLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys and enforces bounded depth/nodes."""

    def __init__(self, stream):
        super().__init__(stream)
        self._node_count = 0


def _check_explicit_mapping_keys(loader, mapping_node, visited=None, depth: int = 0):
    """Validate explicit mapping keys before merge flattening so inline merge duplicates are also caught."""
    if depth > MAX_YAML_DEPTH:
        raise yaml.constructor.ConstructorError(
            "while parsing YAML",
            getattr(mapping_node, "start_mark", None),
            f"YAML nesting depth exceeds limit ({MAX_YAML_DEPTH})",
            getattr(mapping_node, "start_mark", None),
        )
    if visited is None:
        visited = set()
    node_id = id(mapping_node)
    if node_id in visited:
        return
    visited.add(node_id)
    seen = set()
    for key_node, value_node in mapping_node.value:
        if getattr(key_node, "tag", None) == "tag:yaml.org,2002:merge":
            if isinstance(value_node, yaml.MappingNode):
                _check_explicit_mapping_keys(loader, value_node, visited, depth + 1)
            elif isinstance(value_node, yaml.SequenceNode):
                for item_node in value_node.value:
                    if isinstance(item_node, yaml.MappingNode):
                        _check_explicit_mapping_keys(loader, item_node, visited, depth + 1)
            key_ident = (key_node.tag, key_node.value)
            if key_ident in seen:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    mapping_node.start_mark,
                    f"duplicate YAML key {key_node.value!r}",
                    key_node.start_mark,
                )
            seen.add(key_ident)
            continue
        if isinstance(key_node, yaml.ScalarNode):
            try:
                key_ident = loader.construct_object(key_node, deep=True)
            except TypeError:
                key_ident = (key_node.tag, key_node.value)
            if key_ident in seen:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    mapping_node.start_mark,
                    f"duplicate YAML key {key_node.value!r}",
                    key_node.start_mark,
                )
            seen.add(key_ident)


def _check_unique_mapping_keys(loader, node):
    """Validate explicit keys before flatten_mapping so merge overrides stay valid."""
    _check_explicit_mapping_keys(loader, node)
    loader.flatten_mapping(node)
    return loader.construct_mapping(node, deep=True)


_SafeUniqueLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _check_unique_mapping_keys,
)


def _copy_yaml_tree(value, _budget: Optional[List[int]] = None):
    """Copy each container occurrence independently, including merged values, enforcing node budget."""
    budget = _budget if _budget is not None else [0]
    budget[0] += 1
    if budget[0] > MAX_YAML_NODES:
        raise ValueError(f"YAML expanded node count exceeds limit ({MAX_YAML_NODES})")
    if isinstance(value, dict):
        return {key: _copy_yaml_tree(item, budget) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy_yaml_tree(item, budget) for item in value]
    if isinstance(value, tuple):
        return tuple(_copy_yaml_tree(item, budget) for item in value)
    if isinstance(value, set):
        return value.copy()
    return value


class _UniqueKeyLoader(yaml.SafeLoader):
    """Check explicit keys before merges, bound aliases/depth, then detach shared YAML containers."""

    def __init__(self, stream):
        super().__init__(stream)
        self._node_count = 0

    def construct_document(self, node):
        self._refuse_repeated_keys(node, checked=set(), active=set(), depth=0)
        return _copy_yaml_tree(super().construct_document(node), _budget=[0])

    def _refuse_repeated_keys(self, node, checked, active, depth: int = 0):
        if depth > MAX_YAML_DEPTH:
            raise yaml.constructor.ConstructorError(
                None, None, f"YAML nesting depth exceeds limit ({MAX_YAML_DEPTH})", getattr(node, "start_mark", None)
            )
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise yaml.constructor.ConstructorError(
                None, None, f"YAML node count exceeds limit ({MAX_YAML_NODES})", getattr(node, "start_mark", None)
            )
        if node in checked:
            return
        if node in active:
            raise yaml.constructor.ConstructorError(
                None, None, "recursive YAML reference cannot be copied", node.start_mark
            )
        active.add(node)
        if isinstance(node, yaml.MappingNode):
            keys = set()
            for key_node, value_node in node.value:
                if isinstance(key_node, yaml.ScalarNode):
                    ident = (
                        (key_node.tag, key_node.value)
                        if key_node.tag == "tag:yaml.org,2002:merge"
                        else self.construct_object(key_node)
                    )
                    if ident in keys:
                        raise yaml.constructor.ConstructorError(
                            None, None, f"duplicate key {key_node.value!r}", key_node.start_mark
                        )
                    keys.add(ident)
                self._refuse_repeated_keys(key_node, checked, active, depth + 1)
                self._refuse_repeated_keys(value_node, checked, active, depth + 1)
        elif isinstance(node, yaml.SequenceNode):
            for item in node.value:
                self._refuse_repeated_keys(item, checked, active, depth + 1)
        active.remove(node)
        checked.add(node)


class _StateDumper(yaml.SafeDumper):
    """YAML SafeDumper that emits clean literal structures without anchors."""

    def ignore_aliases(self, data):
        return True


def _assert_safe_path(target_path: Path, allowed_root: Optional[Path] = None) -> Path:
    """Reject symlink components (within allowed_root when given, or up to nearest existing parent)."""
    raw_abs = Path(os.path.abspath(str(target_path)))
    if allowed_root is not None:
        root_abs = Path(os.path.abspath(str(allowed_root)))
        if root_abs.is_symlink():
            raise ValueError(f"Symlink root rejected: {root_abs}")
        try:
            rel = raw_abs.relative_to(root_abs)
        except ValueError:
            raise ValueError(f"Path {target_path} escapes allowed root {allowed_root}")
        cur = root_abs
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink path component rejected: {cur}")
        if not raw_abs.resolve().is_relative_to(root_abs.resolve()):
            raise ValueError(f"Resolved path {raw_abs.resolve()} escapes allowed root {allowed_root}")
    else:
        if raw_abs.is_symlink() or target_path.is_symlink():
            raise ValueError(f"Symlink path rejected: {target_path}")
        check_parts = Path(os.path.abspath(str(target_path)))
        cur = Path("/") if check_parts.is_absolute() else Path(".")
        for part in check_parts.parts:
            if part in ("", "/"):
                continue
            cur = cur / part
            if cur.is_symlink() and len(cur.parts) > 2:
                raise ValueError(f"Symlink path component rejected: {cur}")
    return raw_abs


def _assert_safe_state_path(path: Path, allowed_root: Optional[Path] = None) -> Path:
    """Reject symlink components in task queue path and enforce containment when allowed_root is provided."""
    abs_p = Path(os.path.abspath(str(path)))
    cur = Path("/") if abs_p.is_absolute() else Path(".")
    for part in abs_p.parts:
        if part in ("", "/"):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink path component rejected: {cur}")
    if allowed_root is not None:
        if not abs_p.resolve().is_relative_to(allowed_root.resolve()):
            raise ValueError(f"Path escapes allowed root {allowed_root}: {path}")
    return abs_p


def _safe_read_bytes(target_path: Path, allowed_root: Optional[Path] = None, max_bytes: int = MAX_YAML_BYTES) -> bytes:
    """Read raw bytes without following symlinks and within bounded size."""
    safe_p = _assert_safe_path(target_path, allowed_root=allowed_root)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(safe_p), flags)
    with os.fdopen(fd, "rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Input file {target_path} exceeds MAX_YAML_BYTES ({max_bytes})")
    return data


def _safe_read_yaml_text(path: Path, max_bytes: int = MAX_YAML_BYTES) -> str:
    """Read UTF-8 text from regular non-symlink file via O_NOFOLLOW with strict byte limit."""
    _assert_safe_state_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"YAML file exceeds MAX_YAML_BYTES ({max_bytes}): {path}")
    return raw.decode("utf-8")


def safe_load_yaml_bounded(raw_text: str, unique_tree: bool = False) -> Any:
    """Parse YAML string with byte-size, alias-count, node-count, and depth limits."""
    if not isinstance(raw_text, str):
        raise ValueError("YAML input must be text")
    if len(raw_text.encode("utf-8")) > MAX_YAML_BYTES:
        raise ValueError(f"YAML payload exceeds MAX_YAML_BYTES ({MAX_YAML_BYTES})")
    alias_count = 0
    token_count = 0
    max_tokens = MAX_YAML_NODES * 8
    for tok in yaml.scan(raw_text, Loader=yaml.SafeLoader):
        token_count += 1
        if token_count > max_tokens:
            raise ValueError(f"YAML token count exceeds limit ({max_tokens})")
        if isinstance(tok, yaml.AliasToken):
            alias_count += 1
            if alias_count > MAX_YAML_ALIASES:
                raise ValueError(f"YAML alias expansion limit exceeded ({MAX_YAML_ALIASES})")
    if unique_tree:
        return yaml.load(raw_text, Loader=_UniqueKeyLoader)
    loader = _SafeUniqueLoader(raw_text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        visited = set()

        def _count(n, depth: int = 0) -> None:
            if depth > MAX_YAML_DEPTH:
                raise ValueError(f"YAML nesting depth exceeds {MAX_YAML_DEPTH}")
            nid = id(n)
            if nid in visited:
                return
            visited.add(nid)
            if len(visited) > MAX_YAML_NODES:
                raise ValueError(f"YAML node count exceeds {MAX_YAML_NODES}")
            if isinstance(n, yaml.MappingNode):
                for kn, vn in n.value:
                    _count(kn, depth + 1)
                    _count(vn, depth + 1)
            elif isinstance(n, yaml.SequenceNode):
                for item in n.value:
                    _count(item, depth + 1)

        _count(node, 0)
        return loader.construct_document(node)
    finally:
        loader.dispose()


def _safe_load_yaml_unique(source: Any, allowed_root: Optional[Path] = None) -> Any:
    """Parse YAML from a Path or string rejecting symlinks, Billion Laughs aliases, and duplicate keys."""
    raw_text = _safe_read_bytes(source, allowed_root=allowed_root).decode("utf-8") if isinstance(source, Path) else source
    return safe_load_yaml_bounded(raw_text)


def _unwrap_blocks(phase_data: Optional[Dict]) -> Dict:
    """Normalize Option-C (`blocks:` wrapper) and Dual-Output direct YAML files."""
    if not isinstance(phase_data, dict):
        return {}
    blocks = phase_data.get("blocks")
    if isinstance(blocks, dict):
        return blocks
    return {k: v for k, v in phase_data.items() if k not in _PHASE_META_KEYS}


def _evict_phase_cache(target_path: Path) -> None:
    """Invalidate entries in shared _PHASE_DATA_CACHE belonging to target_path."""
    resolved = str(target_path.resolve())
    for k in [key for key in _PHASE_DATA_CACHE if key == resolved or key.startswith(resolved + ":")]:
        _PHASE_DATA_CACHE.pop(k, None)
