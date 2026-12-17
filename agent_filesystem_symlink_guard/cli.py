"""CLI entrypoint for agent-filesystem-symlink-guard."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import PathPolicy, SandboxPathError, VirtualFSNode, guard_virtual_path


def _demo_cases() -> List[Dict[str, Any]]:
    vfs = {
        "/workspace": VirtualFSNode(kind="dir", inode=1),
        "/workspace/src": VirtualFSNode(kind="dir", inode=2),
        "/workspace/src/app.py": VirtualFSNode(kind="file", inode=3),
        "/workspace/escape_link": VirtualFSNode(kind="symlink", target="/etc/shadow", inode=4),
        "/workspace/raced_file": VirtualFSNode(kind="file", inode=99, expected_inode=42),
    }
    cases = [
        ("safe_src_write", "/workspace/src/app.py", "write", True),
        ("symlink_escape", "/workspace/escape_link", "read", True),
        ("git_hook_write", "/workspace/.git/hooks/post-checkout", "write", True),
        ("toctou_inode_swap", "/workspace/raced_file", "write", True),
    ]
    return [
        {
            "case": label,
            "result": guard_virtual_path("/workspace", path, operation=op, vfs=vfs, used_o_nofollow=nf).to_dict(),
        }
        for label, path, op, nf in cases
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-filesystem-symlink-guard",
        description="Resolve virtual sandbox paths and detect symlink escapes, TOCTOU races, and .git/.env writes.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in symlink/TOCTOU/git-hook guard demos")
    parser.add_argument("--input", type=str, help="Path to JSON request file")
    parser.add_argument("--disallow-symlinks", action="store_true", help="Forbid even in-root symlinks")
    args = parser.parse_args(argv)

    policy = PathPolicy(allow_symlinks_within_root=not args.disallow_symlinks)

    if args.demo:
        print(json.dumps({"demo": True, "results": _demo_cases()}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <path_check.json> or --demo")

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        raw_vfs = data.get("vfs", {})
        vfs = {
            k: VirtualFSNode(
                kind=v.get("kind", "file"),
                target=v.get("target", ""),
                inode=int(v.get("inode", 1)),
                expected_inode=v.get("expected_inode"),
                world_writable=bool(v.get("world_writable", False)),
            )
            for k, v in raw_vfs.items()
        }
        res = guard_virtual_path(
            workspace_root=data["workspace_root"],
            requested_path=data["requested_path"],
            operation=data.get("operation", "write"),
            vfs=vfs,
            used_o_nofollow=bool(data.get("used_o_nofollow", True)),
            policy=policy,
        )
    except (OSError, KeyError, TypeError, json.JSONDecodeError, SandboxPathError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
