"""MCP server, READ only: get_diff and get_file for one PR directory (base/ and head/)."""
import difflib, os
from pathlib import Path
from mcp.server import MCPServer

PR = Path(os.environ["PR_DIR"]).resolve()
server = MCPServer("git-read", log_level="ERROR")


def _read(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []


@server.tool()
def get_diff() -> str:
    """Unified diff of the pull request."""
    names = sorted({p.relative_to(PR / side).as_posix() for side in ("base", "head")
                    for p in (PR / side).rglob("*") if p.is_file() and "__pycache__" not in p.parts})
    out = []
    for n in names:
        d = list(difflib.unified_diff(_read(PR / "base" / n), _read(PR / "head" / n), f"a/{n}", f"b/{n}", lineterm=""))
        if d:
            out += [f"diff --git a/{n} b/{n}", *d]
    return "\n".join(out)


@server.tool()
def get_file(path: str) -> str:
    """Content of a file at the PR head."""
    target = (PR / "head" / path).resolve()
    if not target.is_relative_to(PR / "head"):
        raise ValueError("path outside repository")
    return "\n".join(_read(target))


if __name__ == "__main__":
    server.run("stdio")
