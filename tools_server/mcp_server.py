"""
mcp_server.py
--------------
Exposes dummy_tools.py over the Model Context Protocol (MCP) using FastMCP.

Run standalone for debugging:
    python tools_server/mcp_server.py

The Worker agent (agents/worker_agent.py) connects to this exact script as
a subprocess via stdio, the same way it would connect to any real MCP
server (e.g. a Gmail or filesystem MCP server). This is what satisfies the
"MCP Server" requirement of the capstone rubric -- tools are not hard-wired
function calls inside the agent, they're served over the protocol.
"""

import json
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from dummy_tools import FIXTURE_ENV, RECEIPTS_ENV, TOOL_NAMES, SimulatedWorld


def main() -> None:
    fixture = os.environ.get(FIXTURE_ENV)
    receipts = os.environ.get(RECEIPTS_ENV)
    world = SimulatedWorld(
        fixture=json.loads(fixture) if fixture is not None else None,
        receipts_path=Path(receipts) if receipts is not None else None,
    )
    server = FastMCP("sentinel-demo-tools")
    for name in TOOL_NAMES:
        server.tool()(getattr(world, name))
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
