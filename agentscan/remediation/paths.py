"""Filesystem boundaries shared by remediation planners and writers."""

from __future__ import annotations

import os
from pathlib import Path

from agentscan.guard.path import CanonicalPathGuard, PathSecurityError, canonical_root


def contained_path(root: Path, requested: str | Path) -> Path:
    """Resolve beneath a trusted root, rejecting links on the requested path."""
    root = canonical_root(root)
    guard = CanonicalPathGuard(root)
    path = Path(requested)
    if not path.is_absolute():
        path = (root.parent if root.is_file() else root) / path
    # Compare the lexical absolute path with the canonical result so every
    # symlink or junction in the requested chain is rejected, even when it
    # still points inside the root. Planning and application must address the
    # exact same file.
    lexical_path = os.path.abspath(os.fspath(path))
    resolved = guard.resolve_safe(path)
    if os.path.normcase(lexical_path) != os.path.normcase(os.fspath(resolved)):
        raise PathSecurityError(f"Remediation paths must not contain links: {lexical_path}")
    return resolved
