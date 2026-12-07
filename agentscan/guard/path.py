# agentscan/guard/path.py
#
# Canonical path resolution and filesystem containment firewall.

from __future__ import annotations

import os
from pathlib import Path


class PathSecurityError(PermissionError):
    """Raised when an operation attempts to break filesystem containment."""

    pass


def canonical_root(path: str | Path) -> Path:
    """Normalize an operator-selected root without changing its meaning.

    The returned path is absolute, has ``..`` segments removed and resolves
    symlinks and junctions. Callers must still contain every derived child path
    with :class:`CanonicalPathGuard`; this helper only establishes a stable,
    non-relative starting point for that containment check.
    """
    normalized = os.path.realpath(os.fspath(path))
    anchor = os.path.splitdrive(normalized)[0] + os.sep
    if not normalized.startswith(anchor):
        raise PathSecurityError(f"Path must resolve to an absolute location: {path!r}")
    return Path(normalized)


class CanonicalPathGuard:
    """
    Guarantees that file operations remain strictly within an allowed root.

    Defeats symlink escapes, parent directory traversal, and null-byte injection.
    """

    def __init__(self, allowed_root: str | Path) -> None:
        """
        Initialize the CanonicalPathGuard with an allowed root boundary.

        Parameters
        ----------
        allowed_root : str | Path
            The base directory serving as the containment root boundary.

        Raises
        ------
        FileNotFoundError
            If `allowed_root` does not exist on the filesystem.
        """
        normalized_root = os.path.realpath(os.fspath(allowed_root))
        anchor = os.path.splitdrive(normalized_root)[0] + os.sep
        if not normalized_root.startswith(anchor):
            raise PathSecurityError(f"Configured allowed_root must be absolute: '{allowed_root}'")
        self.allowed_root: Path = Path(normalized_root)
        if not self.allowed_root.exists():
            raise FileNotFoundError(
                f"Configured allowed_root does not exist: '{self.allowed_root}'"
            )

    def resolve_safe(self, requested_path: str | Path, must_exist: bool = False) -> Path:
        """
        Resolves `requested_path` to an absolute path within `self.allowed_root`.

        Parameters
        ----------
        requested_path : str | Path
            The raw path string or Path from untrusted input.
        must_exist : bool
            If True, raises FileNotFoundError if the path doesn't exist.

        Returns
        -------
        Path
            The resolved, contained absolute Path.

        Raises
        ------
        PathSecurityError
            If the resolved path escapes the allowed_root boundary.
        FileNotFoundError
            If must_exist is True and the target path does not exist.
        """
        clean_path = str(requested_path)
        if "\x00" in clean_path:
            raise PathSecurityError("Null bytes are not permitted in filesystem paths")
        target = Path(clean_path)

        if not target.is_absolute():
            target = self.allowed_root / target

        # The realpath + startswith pair is the containment boundary and the
        # canonical result is returned directly. Re-resolving a checked path
        # would give static analysers a second tainted sink and would also race
        # any link replaced between the check and the caller's filesystem call.
        normalized_target = os.path.realpath(os.fspath(target))
        normalized_root = os.path.realpath(os.fspath(self.allowed_root))
        if normalized_target == normalized_root:
            # The root itself is validated to exist by __init__ and needs no
            # child-prefix check.
            return Path(normalized_root)
        if not normalized_target.startswith(normalized_root + os.sep):
            raise PathSecurityError(
                f"Path containment violation: Target '{normalized_target}' "
                f"escapes containment boundary '{self.allowed_root}'"
            )
        if must_exist and not os.path.exists(normalized_target):
            raise FileNotFoundError(f"Requested path does not exist: '{normalized_target}'")

        # Keep the lexical assertion for platforms whose canonicalisation rules
        # differ, but derive it from the already-checked path.
        resolved_target = Path(normalized_target)
        if not resolved_target.is_relative_to(Path(normalized_root)):
            raise PathSecurityError(
                f"Path containment violation: Target '{resolved_target}' "
                f"escapes containment boundary '{self.allowed_root}'"
            )

        return resolved_target
