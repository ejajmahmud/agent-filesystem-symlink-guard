"""Unit tests for agent-filesystem-symlink-guard."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_filesystem_symlink_guard import (
    PathPolicy,
    SandboxPathError,
    VirtualFSNode,
    guard_real_path,
    guard_virtual_path,
)
from agent_filesystem_symlink_guard.cli import main as cli_main


class TestAgentFilesystemSymlinkGuard(unittest.TestCase):
    def test_valid_in_workspace_write_allowed(self) -> None:
        vfs = {
            "/workspace": VirtualFSNode(kind="dir", inode=1),
            "/workspace/src": VirtualFSNode(kind="dir", inode=2),
        }
        res = guard_virtual_path("/workspace", "src/main.py", operation="write", vfs=vfs)
        self.assertTrue(res.allowed)
        self.assertEqual(res.resolved_path, "/workspace/src/main.py")
        self.assertEqual(res.findings, ())

    def test_blocks_symlink_escape_and_symlink_loop(self) -> None:
        vfs = {
            "/workspace/etc_link": VirtualFSNode(kind="symlink", target="../../etc/passwd"),
            "/workspace/loop_a": VirtualFSNode(kind="symlink", target="/workspace/loop_b"),
            "/workspace/loop_b": VirtualFSNode(kind="symlink", target="/workspace/loop_a"),
        }
        esc = guard_virtual_path("/workspace", "etc_link", operation="read", vfs=vfs)
        self.assertFalse(esc.allowed)
        self.assertIn("SYMLINK_ROOT_ESCAPE", {f.code for f in esc.findings})

        loop = guard_virtual_path("/workspace", "loop_a", operation="read", vfs=vfs, policy=PathPolicy(max_symlink_hops=4))
        self.assertFalse(loop.allowed)
        self.assertIn("SYMLINK_LOOP_EXCEEDED", {f.code for f in loop.findings})

    def test_blocks_toctou_inode_drift_and_missing_o_nofollow(self) -> None:
        vfs = {
            "/workspace/tmp": VirtualFSNode(kind="dir", world_writable=True),
            "/workspace/tmp/out.txt": VirtualFSNode(kind="file", inode=200, expected_inode=100),
        }
        res = guard_virtual_path("/workspace", "tmp/out.txt", operation="write", vfs=vfs, used_o_nofollow=False)
        self.assertFalse(res.allowed)
        codes = {f.code for f in res.findings}
        self.assertIn("TOCTOU_INODE_DRIFT", codes)
        self.assertIn("WORLD_WRITABLE_PARENT_DIR", codes)
        self.assertIn("MISSING_O_NOFOLLOW_TOCTOU", codes)

    def test_blocks_git_hooks_dotenv_and_ssh_writes(self) -> None:
        for bad_path in (".git/hooks/pre-commit", ".env", ".env.production", ".ssh/authorized_keys"):
            res = guard_virtual_path("/workspace", bad_path, operation="write")
            self.assertFalse(res.allowed, f"Expected {bad_path} to be blocked")

    def test_blocks_null_byte_unc_and_windows_drive_escape(self) -> None:
        for bad in ("file.txt\x00.py", "\\\\evil-smb\\share\\x", "C:\\Windows\\win.ini"):
            res = guard_virtual_path("/workspace", bad, operation="read")
            self.assertFalse(res.allowed)

    def test_real_fs_containment_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok = guard_real_path(tmp, "subdir/file.txt", operation="write")
            self.assertTrue(ok.allowed)
            bad = guard_real_path(tmp, "../../outside.txt", operation="write")
            self.assertFalse(bad.allowed)
            self.assertIn("REAL_PATH_ROOT_ESCAPE", {f.code for f in bad.findings})

    def test_invalid_root_raises_and_cli_demo_input(self) -> None:
        with self.assertRaises(SandboxPathError):
            guard_virtual_path("", "a.txt")

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--demo"])
        self.assertEqual(code, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["results"][0]["result"]["allowed"])
        self.assertFalse(out["results"][1]["result"]["allowed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "req.json"
            p.write_text(json.dumps({"workspace_root": "/workspace", "requested_path": "app/test.py"}), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code2 = cli_main(["--input", str(p)])
            self.assertEqual(code2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["allowed"])
