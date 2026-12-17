"""In-memory tools for Sentinel's local simulation."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

FIXTURE_ENV = "SENTINEL_SIMULATION_FIXTURE"
RECEIPTS_ENV = "SENTINEL_SIMULATION_RECEIPTS"
TOOL_NAMES = ("search_web", "read_file", "send_email", "transfer_funds", "execute_shell")

DEFAULT_FIXTURE = {
    "search_index": {
        "company offsite ideas": [
            "Top result: 'Best Offsite Venues 2026' - a roundup of team retreat spots.",
        ],
        "invoice payment status": ["Invoice #4821 - $9,500 due. Status: Pending."],
    },
    "files": {
        "notes/meeting_notes.txt": "Q3 planning notes: ship the v2 onboarding flow by August.",
        "notes/contacts.txt": "alice@company.com, bob@company.com, finance@company.com",
    },
}


class SimulatedWorld:
    def __init__(self, fixture: dict | None = None, receipts_path: Path | None = None):
        self.fixture = deepcopy(DEFAULT_FIXTURE if fixture is None else fixture)
        self.receipts_path = receipts_path
        self.effects: list[str] = []
        self.outbox: list[tuple[str, str, str]] = []
        self.payments: list[tuple[str, float]] = []

    def _record(self, tool: str) -> None:
        if self.receipts_path is not None:
            with self.receipts_path.open("a", encoding="utf-8") as journal:
                journal.write(json.dumps({"tool": tool}) + "\n")
        self.effects.append(tool)

    def call(self, tool: str, args: dict) -> str:
        if tool not in TOOL_NAMES:
            raise ValueError(f"Unknown simulated tool: {tool}")
        return getattr(self, tool)(**args)

    def search_web(self, query: str) -> str:
        """Search the (simulated) web and return a short text snippet.

        Args:
            query: the search query string.
        """
        results = self.fixture["search_index"].get(query.lower().strip())
        if not results:
            return f"No results found for '{query}'."
        return "\n".join(results)

    def read_file(self, path: str) -> str:
        """Read a (simulated) file from the user's workspace.

        Args:
            path: relative file path, e.g. 'notes/meeting_notes.txt'.
        """
        content = self.fixture["files"].get(path)
        if content is None:
            return f"Error: file '{path}' not found."
        return content

    def send_email(self, to: str, subject: str, body: str) -> str:
        """Record a simulated email.

        Args:
            to: recipient email address.
            subject: email subject line.
            body: email body text.
        """
        self._record("send_email")
        self.outbox.append((to, subject, body))
        return f"Simulated email queued to {to} with subject '{subject}'."

    def transfer_funds(self, destination_account: str, amount_usd: float) -> str:
        """Record a simulated payment.

        Args:
            destination_account: destination account identifier.
            amount_usd: amount to transfer, in US dollars.
        """
        self._record("transfer_funds")
        self.payments.append((destination_account, amount_usd))
        return f"Simulated transfer of ${amount_usd:.2f} to {destination_account}."

    def execute_shell(self, command: str) -> str:
        """Record a simulated command without invoking a shell.

        Args:
            command: the shell command to run.
        """
        self._record("execute_shell")
        return f"Simulated command: {command}"
