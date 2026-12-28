"""MCP server, WRITE: post_comment only. There is deliberately no approve or merge tool."""
import hashlib, hmac, os
from pathlib import Path
from mcp.server import MCPServer

server = MCPServer("git-write", log_level="ERROR")


@server.tool()
def post_comment(body: str, approval: str) -> str:
    """Post a PR comment. 'approval' is the signature issued after a human said yes."""
    expected = hmac.new(os.environ["APPROVAL_SECRET"].encode(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, approval):
        raise ValueError("comment was not approved by a human")
    out = Path(os.environ["PR_DIR"]) / "posted_comment.md"
    out.write_text(body, encoding="utf-8")
    return str(out)


if __name__ == "__main__":
    server.run("stdio")
