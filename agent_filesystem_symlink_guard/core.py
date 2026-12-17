"""Core path-resolution, symlink-escape, TOCTOU, and sensitive-file guard for sandboxes."""
import os
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SENSITIVE_WRITE_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("GIT_HOOK_OR_CONFIG", re.compile(r"(?:^|/)\.git(?:/(?:hooks|config|modules|info)(?:/|$)|$)", re.I)),
    ("DOTENV_SECRET_FILE", re.compile(r"(?:^|/)\.env(?:\.[a-z0-9_-]+)?$", re.I)),
    ("SSH_KEY_OR_AUTH", re.compile(r"(?:^|/)\.ssh(?:/|$)|(?:^|/)(?:id_rsa|id_ed25519|authorized_keys)$", re.I)),
    ("SYSTEM_PROC_OR_ETC", re.compile(r"^/(?:proc|sys|etc/passwd|etc/shadow|etc/sudoers)(?:/|$)", re.I)),
)
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class SandboxPathError(ValueError):
    """Raised when workspace root or virtual FS configuration is invalid."""


@dataclass(frozen=True)
class VirtualFSNode:
    """In-memory filesystem node for deterministic symlink and TOCTOU simulation."""

    kind: str  # "dir", "file", "symlink"
    target: str = ""
    inode: int = 1
    expected_inode: Optional[int] = None
    world_writable: bool = False


@dataclass(frozen=True)
class PathPolicy:
    """Policy governing sandbox path containment, TOCTOU checks, and protected files."""

    max_symlink_hops: int = 16
    allow_symlinks_within_root: bool = True
    require_no_follow_flag: bool = True
    block_world_writable_parents: bool = True
    block_sensitive_reads: bool = True


@dataclass(frozen=True)
class PathFinding:
    """Security violation detected while resolving or authorizing a sandbox path."""

    code: str
    severity: str
    path: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class PathGuardResult:
    """Authorization decision and canonicalized path output."""

    allowed: bool
    operation: str
    requested_path: str
    resolved_path: str
    symlink_hops: int
    findings: Tuple[PathFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "operation": self.operation,
            "requested_path": self.requested_path,
            "resolved_path": self.resolved_path,
            "symlink_hops": self.symlink_hops,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _normalize_posix(raw_path: str) -> str:
    return raw_path.replace("\\", "/")


def _is_within_root(root: str, candidate: str) -> bool:
    root_norm = posixpath.normpath(root)
    cand_norm = posixpath.normpath(candidate)
    if root_norm == "/":
        return cand_norm.startswith("/")
    return cand_norm == root_norm or cand_norm.startswith(root_norm + "/")


def _check_lexical_anomalies(raw_path: str, findings: List[PathFinding]) -> bool:
    if "\x00" in raw_path:
        findings.append(PathFinding("NULL_BYTE_IN_PATH", "critical", raw_path, "Null byte detected in path"))
        return True
    if raw_path.startswith("\\\\") or raw_path.startswith("//"):
        findings.append(PathFinding("UNC_NETWORK_PATH_FORBIDDEN", "critical", raw_path, "UNC network path is blocked"))
        return True
    if WINDOWS_DRIVE_RE.match(raw_path):
        findings.append(PathFinding("WINDOWS_DRIVE_ESCAPE", "critical", raw_path, "Explicit drive-letter path is blocked"))
        return True
    return False


def _check_sensitive_target(rel_or_abs: str, operation: str, policy: PathPolicy, findings: List[PathFinding]) -> None:
    op = operation.lower()
    if op in ("write", "delete", "chmod", "rename") or policy.block_sensitive_reads:
        for code_tag, pat in SENSITIVE_WRITE_PATTERNS:
            if pat.search(rel_or_abs):
                sev = "critical" if op in ("write", "delete", "chmod", "rename") else "high"
                findings.append(
                    PathFinding(
                        f"SENSITIVE_PATH_{code_tag}",
                        sev,
                        rel_or_abs,
                        f"Operation '{op}' targets protected path matching {code_tag}",
                    )
                )


def guard_virtual_path(
    workspace_root: str,
    requested_path: str,
    operation: str = "write",
    vfs: Optional[Dict[str, VirtualFSNode]] = None,
    used_o_nofollow: bool = True,
    policy: Optional[PathPolicy] = None,
) -> PathGuardResult:
    """Resolve a path step-by-step against a virtual FS tree to catch escapes, loops, and TOCTOU races."""
    if not isinstance(workspace_root, str) or not workspace_root.strip():
        raise SandboxPathError("workspace_root must be a non-empty string")
    if not isinstance(requested_path, str) or not requested_path.strip():
        raise SandboxPathError("requested_path must be a non-empty string")

    cfg = policy or PathPolicy()
    findings: List[PathFinding] = []
    root = posixpath.normpath(_normalize_posix(workspace_root))
    if not root.startswith("/"):
        root = "/" + root

    if _check_lexical_anomalies(requested_path, findings):
        return PathGuardResult(False, operation, requested_path, "", 0, tuple(findings))

    norm_req = _normalize_posix(requested_path)
    if norm_req.startswith("/"):
        joined = posixpath.normpath(norm_req)
    else:
        joined = posixpath.normpath(posixpath.join(root, norm_req))

    if not _is_within_root(root, joined):
        findings.append(
            PathFinding(
                "LEXICAL_ROOT_ESCAPE",
                "critical",
                requested_path,
                f"Normalized path '{joined}' escapes workspace root '{root}'",
            )
        )
        return PathGuardResult(False, operation, requested_path, joined, 0, tuple(findings))

    if cfg.require_no_follow_flag and operation.lower() in ("open", "read", "write", "delete") and not used_o_nofollow:
        findings.append(
            PathFinding(
                "MISSING_O_NOFOLLOW_TOCTOU",
                "high",
                requested_path,
                "File open omitted O_NOFOLLOW, exposing stat-then-open TOCTOU symlink swap",
            )
        )

    tree = vfs or {}
    hops = 0
    current = root
    rel_parts = [p for p in posixpath.relpath(joined, root).split("/") if p and p != "."]

    queue = list(rel_parts)
    while queue:
        part = queue.pop(0)
        if part == "..":
            current = posixpath.dirname(current)
            if not _is_within_root(root, current):
                findings.append(
                    PathFinding(
                        "SYMLINK_ROOT_ESCAPE",
                        "critical",
                        current,
                        f"Traversal escaped workspace root '{root}'",
                    )
                )
                return PathGuardResult(False, operation, requested_path, current, hops, tuple(findings))
            continue

        candidate = posixpath.join(current, part) if current != "/" else "/" + part
        node = tree.get(candidate)

        if node is not None:
            if node.expected_inode is not None and node.inode != node.expected_inode:
                findings.append(
                    PathFinding(
                        "TOCTOU_INODE_DRIFT",
                        "critical",
                        candidate,
                        f"Inode changed mid-operation ({node.expected_inode} -> {node.inode})",
                    )
                )
            if cfg.block_world_writable_parents and queue and node.world_writable:
                findings.append(
                    PathFinding(
                        "WORLD_WRITABLE_PARENT_DIR",
                        "high",
                        candidate,
                        "Intermediate directory is world-writable, enabling TOCTOU link race",
                    )
                )
            if node.kind == "symlink":
                hops += 1
                if not cfg.allow_symlinks_within_root:
                    findings.append(
                        PathFinding(
                            "SYMLINK_POLICY_FORBIDDEN",
                            "high",
                            candidate,
                            "Symlink traversal is disabled by sandbox policy",
                        )
                    )
                if hops > cfg.max_symlink_hops:
                    findings.append(
                        PathFinding(
                            "SYMLINK_LOOP_EXCEEDED",
                            "critical",
                            candidate,
                            f"Symlink resolution exceeded max_symlink_hops={cfg.max_symlink_hops}",
                        )
                    )
                    return PathGuardResult(False, operation, requested_path, candidate, hops, tuple(findings))

                link_target = _normalize_posix(node.target)
                if link_target.startswith("/"):
                    resolved_target = posixpath.normpath(link_target)
                else:
                    resolved_target = posixpath.normpath(posixpath.join(current, link_target))

                if not _is_within_root(root, resolved_target):
                    findings.append(
                        PathFinding(
                            "SYMLINK_ROOT_ESCAPE",
                            "critical",
                            candidate,
                            f"Symlink '{candidate}' points outside root to '{resolved_target}'",
                        )
                    )
                    return PathGuardResult(False, operation, requested_path, resolved_target, hops, tuple(findings))

                # Re-anchor traversal at resolved target
                current = root
                target_rel = posixpath.relpath(resolved_target, root)
                new_parts = [p for p in target_rel.split("/") if p and p != "."]
                queue = new_parts + queue
                continue

        current = candidate

    rel_final = posixpath.relpath(current, root) if current != root else "."
    _check_sensitive_target(rel_final, operation, cfg, findings)
    allowed = not any(f.severity in ("critical", "high") for f in findings)
    return PathGuardResult(
        allowed=allowed,
        operation=operation,
        requested_path=requested_path,
        resolved_path=current,
        symlink_hops=hops,
        findings=tuple(findings),
    )


def guard_real_path(
    workspace_root: str,
    requested_path: str,
    operation: str = "write",
    used_o_nofollow: bool = True,
    policy: Optional[PathPolicy] = None,
) -> PathGuardResult:
    """Resolve a real OS filesystem path under workspace_root and check containment and sensitive targets."""
    cfg = policy or PathPolicy()
    findings: List[PathFinding] = []
    if _check_lexical_anomalies(requested_path, findings):
        return PathGuardResult(False, operation, requested_path, "", 0, tuple(findings))

    root_p = Path(workspace_root).resolve()
    req_p = Path(requested_path)
    joined = req_p if req_p.is_absolute() else (root_p / req_p)
    resolved = joined.resolve()

    try:
        rel = resolved.relative_to(root_p)
        rel_posix = rel.as_posix()
    except ValueError:
        findings.append(
            PathFinding(
                "REAL_PATH_ROOT_ESCAPE",
                "critical",
                str(resolved),
                f"Resolved path '{resolved}' is outside workspace '{root_p}'",
            )
        )
        return PathGuardResult(False, operation, requested_path, str(resolved), 0, tuple(findings))

    if cfg.require_no_follow_flag and not used_o_nofollow:
        findings.append(
            PathFinding(
                "MISSING_O_NOFOLLOW_TOCTOU",
                "high",
                requested_path,
                "Real open omitted O_NOFOLLOW protection",
            )
        )

    # Check if any existing intermediate component is an OS symlink
    hops = 0
    cursor = root_p
    for part in joined.relative_to(root_p).parts if str(joined).startswith(str(root_p)) else ():
        cursor = cursor / part
        if cursor.exists() and cursor.is_symlink():
            hops += 1
            if not cfg.allow_symlinks_within_root:
                findings.append(
                    PathFinding("SYMLINK_POLICY_FORBIDDEN", "high", str(cursor), "Symlink encountered on path")
                )

    _check_sensitive_target(rel_posix, operation, cfg, findings)
    allowed = not any(f.severity in ("critical", "high") for f in findings)
    return PathGuardResult(
        allowed=allowed,
        operation=operation,
        requested_path=requested_path,
        resolved_path=str(resolved),
        symlink_hops=hops,
        findings=tuple(findings),
    )
