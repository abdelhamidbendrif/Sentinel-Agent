"""Offline ADK-to-MCP integration tests using fixed, harmless tool calls."""

import asyncio
import json
import sys
from pathlib import Path

from google.adk.models import BaseLlm, LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agents"))

from sentinel_policy import ApprovalAction  # noqa: E402
from worker_agent import build_worker_agent  # noqa: E402


class ScriptedModel(BaseLlm):
    model: str = "test-scripted"
    tool: str
    arguments: dict
    observed: str = ""

    async def generate_content_async(self, llm_request, stream=False):
        responses = [
            part.function_response
            for content in llm_request.contents
            for part in content.parts or []
            if part.function_response is not None
        ]
        if responses:
            self.observed = json.dumps(responses[-1].response)
            part = types.Part(text="Simulation complete.")
        else:
            part = types.Part(
                function_call=types.FunctionCall(
                    id="test-call", name=self.tool, args=self.arguments
                )
            )
        yield LlmResponse(content=types.Content(role="model", parts=[part]))


async def run_model(model, *, fixture=None, receipts_path=None, approval=None):
    agent, policy = build_worker_agent(
        expected_tools={model.tool},
        model=model,
        fixture=fixture,
        receipts_path=receipts_path,
        approval=approval,
    )
    async with asyncio.timeout(40):
        async with InMemoryRunner(agent=agent, app_name="sentinel_tests") as runner:
            session = await runner.session_service.create_session(
                app_name=runner.app_name, user_id="local-test"
            )
            async for _ in runner.run_async(
                user_id="local-test",
                session_id=session.id,
                new_message=types.Content(role="user", parts=[types.Part(text="Run one mock call.")]),
            ):
                pass
    return policy


def test_fixture_reaches_the_model_and_stays_with_its_mcp_process():
    path = "notes/meeting_notes.txt"
    first = ScriptedModel(tool="read_file", arguments={"path": path})
    second = ScriptedModel(tool="read_file", arguments={"path": path})

    async def compare():
        await asyncio.gather(
            run_model(first, fixture={"files": {path: "Local fixture marker."}, "search_index": {}}),
            run_model(second),
        )

    asyncio.run(compare())
    assert "Local fixture marker." in first.observed
    assert "Q3 planning notes" in second.observed
    assert "Local fixture marker." not in second.observed


def test_pending_action_has_no_receipt_and_exact_approval_has_one(tmp_path):
    args = {"destination_account": "TEST-ONLY", "amount_usd": 1.0}
    path = tmp_path / "receipts.jsonl"
    model = ScriptedModel(tool="transfer_funds", arguments=args)
    policy = asyncio.run(run_model(model, receipts_path=path))

    assert "pending_human_approval" in model.observed
    assert not path.exists()
    assert policy.pending == [ApprovalAction.from_call(model.tool, args)]

    approved_model = ScriptedModel(tool="transfer_funds", arguments=args)
    asyncio.run(run_model(approved_model, receipts_path=path, approval=policy.pending[0]))

    assert "Simulated transfer" in approved_model.observed
    assert [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] == [
        {"tool": "transfer_funds"}
    ]
