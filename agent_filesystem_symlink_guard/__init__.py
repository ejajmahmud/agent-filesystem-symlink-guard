"""Agent Filesystem Symlink Guard: resolves sandbox paths and blocks symlink/TOCTOU escapes."""
from .core import (
    PathFinding,
    PathGuardResult,
    PathPolicy,
    SandboxPathError,
    VirtualFSNode,
    guard_real_path,
    guard_virtual_path,
)

__version__ = "0.1.0"
__all__ = [
    "PathFinding",
    "PathGuardResult",
    "PathPolicy",
    "SandboxPathError",
    "VirtualFSNode",
    "guard_real_path",
    "guard_virtual_path",
]
