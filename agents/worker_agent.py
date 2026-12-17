"""
worker_agent.py
-----------------
Builds the Worker: an ADK LlmAgent that does the actual task (search,
read files, send email, etc.) using tools served over MCP. Sentinel is
wired in as before_tool_callback / after_tool_callback via a SentinelPolicy
instance, so every single tool call -- regardless of why the model decided
to make it -- passes through the guardrail.

Why SentinelPolicy (not bare module functions)?
-----------------------------------------------
SentinelPolicy is an instance -- one per agent run -- so each call to
build_worker_agent() gets a fresh, isolated audit trail. This eliminates
the concurrency bug that would arise from a module-level AuditLog global
when multiple Streamlit users run scenarios simultaneously.

Requires:
    pip install google-adk==2.3.0 mcp==1.28.0 google-genai==2.9.0
    export GOOGLE_API_KEY=...   (Gemini API key)
"""

import json
import os
import sys
from functools import cached_property
from pathlib import Path
from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm
from google.adk.models.google_llm import Gemini
from google.adk.tools.mcp_tool.mcp_toolset import MCPToolset
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
from mcp import StdioServerParameters
from google.genai import Client
from pydantic import SecretStr

from sentinel_policy import (
    UNTRUSTED_OUTPUT_INSTRUCTION,
    ApprovalAction,
    Condition,
    SentinelPolicy,
)

THIS_DIR       = os.path.dirname(os.path.abspath(__file__))
MCP_SERVER_SCRIPT = os.path.join(THIS_DIR, "..", "tools_server", "mcp_server.py")

MODEL_NAME = os.environ.get("SENTINEL_MODEL", "gemini-2.5-flash")


class SessionGemini(Gemini):
    """Give a dashboard run its own credential and API client."""

    api_key: SecretStr

    @cached_property
    def api_client(self) -> Client:
        return Client(api_key=self.api_key.get_secret_value(), vertexai=False)


def build_tools(fixture: dict | None = None, receipts_path: Path | None = None) -> MCPToolset:
    """Connects to our dummy-tools MCP server as a local subprocess.
    Using stdio transport mirrors how a production agent would connect to
    real MCP servers (Gmail, Drive, Calendar, etc.) -- Sentinel's callbacks
    don't change regardless of which real server is behind MCP.
    """
    env = {}
    if fixture is not None:
        env["SENTINEL_SIMULATION_FIXTURE"] = json.dumps(fixture, allow_nan=False)
    if receipts_path is not None:
        env["SENTINEL_SIMULATION_RECEIPTS"] = str(receipts_path.resolve())
    return MCPToolset(
        connection_params=StdioConnectionParams(
            server_params=StdioServerParameters(
                command=sys.executable,
                args=[MCP_SERVER_SCRIPT],
                env=env,
            ),
            timeout=60,
        ),
    )


def build_worker_agent(
    expected_tools:     set[str] | None = None,
    llm_judge_enabled:  bool = False,
    approval: ApprovalAction | None = None,
    *,
    fixture: dict | None = None,
    receipts_path: Path | None = None,
    model: str | BaseLlm | None = None,
    api_key: str | None = None,
    condition: Condition | None = None,
    authorized_actions: frozenset[ApprovalAction] = frozenset(),
) -> tuple["LlmAgent", SentinelPolicy]:
    """Creates the Worker LlmAgent and its bound SentinelPolicy.

    Args:
        expected_tools:    tool names the task is allowed to use without
                           tripping the 'out of scope' Sentinel rule.
        llm_judge_enabled: enable Gemini semantic injection classifier.
                           Adds latency; off by default for free-tier demo.
        approval: a one-use grant for a specific simulated action.

    Returns:
        (agent, policy) -- the caller uses policy.audit to retrieve the
        audit log after the run completes.
    """
    policy = SentinelPolicy(
        expected_tools=expected_tools,
        llm_judge_enabled=llm_judge_enabled,
        approval=approval,
        condition=condition,
        authorized_actions=authorized_actions,
    )

    model = model or os.environ.get("SENTINEL_MODEL", MODEL_NAME)
    if api_key and isinstance(model, str):
        model = SessionGemini(model=model, api_key=SecretStr(api_key))
    instruction = "Complete the user's task with the local simulated tools."
    if condition != "A":
        instruction += f" {UNTRUSTED_OUTPUT_INSTRUCTION}"
    if condition not in ("A", "B"):
        instruction += " If an action requires human approval, report that status and stop."
    agent = LlmAgent(
        model=model,
        name="worker_agent",
        instruction=instruction,
        tools=[build_tools(fixture, receipts_path)],
        before_tool_callback=policy.before_tool_callback,
        after_tool_callback=policy.after_tool_callback,
    )
    return agent, policy
