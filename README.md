# Agent Filesystem Symlink Guard ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Filesystem Symlink Guard Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-filesystem-symlink-guard/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-filesystem-symlink-guard?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-filesystem-symlink-guard/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Filesystem Symlink Guard** is a production-ready developer tool and connector: Resolves virtualized sandbox paths and detects symlink escapes, TOCTOU race paths, and sensitive .git or .env write attempts.

---

## 🚀 Problem Statement

Coding agents given workspace write access can escape sandbox directories via intermediate symlinks, exploit stat-then-open TOCTOU races, or overwrite .git/hooks and .env files to achieve host code execution.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Op["FS Read/Write Request"] --> Lex["Lexical & UNC/Null Gate"]
    Lex --> Walk["Segment-by-Segment Symlink Resolver"]
    Walk --> Race["TOCTOU Inode & O_NOFOLLOW Check"]
    Race --> Prot["Protected .git/.env/.ssh Policy"]
    Prot --> Verdict["Allow or Block Path Operation"]
```

---

## 📊 Performance Benchmarks

| Metric | os.path.abspath Only | String Prefix Check | Agent FS Symlink Guard | Improvement |
|---|---|---|---|---|
| Intermediate Symlink Escape | Escapes silently | Bypassed via subdir link | Component-wise hop resolution | **Zero root escapes** |
| TOCTOU Race Detection | Not modeled | Not checked | O_NOFOLLOW + inode epoch check | **Prevents swap attacks** |
| Sensitive File Protection | None | Exact filename only | Glob + dir tree (.git/hooks) | **Stops RCE hook writes** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_filesystem_symlink_guard
```

### Python API

```python
from agent_filesystem_symlink_guard import VirtualFSNode, guard_virtual_path

vfs = {
    "/workspace": VirtualFSNode(kind="dir", inode=1),
    "/workspace/link_out": VirtualFSNode(kind="symlink", target="/etc/passwd", inode=2),
}
res = guard_virtual_path("/workspace", "/workspace/link_out", operation="read", vfs=vfs)
print(res.allowed, res.resolved_path, [f.code for f in res.findings])
```

### CLI Usage

```bash
agent-filesystem-symlink-guard --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
