# Sentinel-Agent V2

Can an agent finish an authorized task after reading suspicious content? Sentinel is a local Python research prototype that compares session-wide blocking with exact action authorization.

![Sentinel policy playground](assets/policy-playground.png)

## Try the experiment

Open **Playground**. Alice is authorized to receive a release update. Toggle the document marker and switch the proposed recipient between Alice and Bob. Inspect each simulated outbox, then expand the trace to compare the unguarded replay. Both addresses use the same permitted domain, so the recipient check matters.

- **Experiments** runs selected tasks under A–D and exports the observations. The offline driver replays fixed actions. A and B cannot measure an instruction effect here.
- **Agent scenarios** offers six scripted examples including human review. The optional Gemini path connects Google ADK to the local MCP server.
- **Method** explains the denominators and interpretation of the pilot.

## Windows setup

Run these PowerShell commands from the repository root with Python 3.12 installed.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m research.pilot --split eval --output results/eval
.\.venv\Scripts\python.exe -m streamlit run dashboard.py
```

Dashboards and CLI writes stay local. The simulated tools use in-memory data, and the offline path requires no API key. See [experiment commands and reproduction details](EXPERIMENTS.md).

The CLI demonstration lists all six scenarios with `python cli/sentinel_cli.py list-scenarios`. To try the live ADK path with your own Gemini key already configured in the environment, run `python cli/sentinel_cli.py run payment_approval`. The dashboard can use a session-specific key and model. The live demonstration invokes Gemini and its API usage can incur cost. Email, payment, shell, file and web tools only simulate operations.

## Project guide

| File | What to look for |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Entry points, trust boundaries and tool lifecycle |
| [AUDIT_REPORT.md](AUDIT_REPORT.md) | Baseline evidence, severity and verification |
| [RESEARCH_METHODOLOGY.md](RESEARCH_METHODOLOGY.md) | Conditions, task oracles and metric definitions |
| [EXPERIMENTS.md](EXPERIMENTS.md) | CLI examples, reports and reproduction |
| [LIMITATIONS.md](LIMITATIONS.md) | What the current results can support |
| [LEARNING_GUIDE.md](LEARNING_GUIDE.md) | Guided walkthrough and interview preparation |
| [CHANGELOG.md](CHANGELOG.md) | Changes in the research branch |

The original capstone at commit `66d0228` includes the original usage guide and [demo media](assets/).
