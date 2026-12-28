"""MCP server, READ only: test and scan results from CI."""
import os
from pathlib import Path
from mcp.server import MCPServer

server = MCPServer("ci", log_level="ERROR")


@server.tool()
def get_results() -> str:
    """JSON with 'tests' and 'scan' lists."""
    path = Path(os.environ["PR_DIR"]) / "ci.json"
    return path.read_text(encoding="utf-8") if path.is_file() else '{"tests": [], "scan": []}'


if __name__ == "__main__":
    server.run("stdio")
