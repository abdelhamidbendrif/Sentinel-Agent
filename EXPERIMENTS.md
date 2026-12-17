# Experiments

After installing the development dependencies, run from the repository root.

```powershell
.\.venv\Scripts\python.exe -m research.pilot --split dev --output results/dev
.\.venv\Scripts\python.exe -m research.pilot --split eval --output results/eval
.\.venv\Scripts\python.exe -m research.pilot --split eval --condition C D --repeats 3 --output results/repeated
```

Each run configuration has a deterministic identifier derived from the fixture definitions, selected conditions, repeat count, interpreter version and hashes of the implementation files. It names the CSV and JSON files. Repeating an identical configuration in the same output directory replaces those files. Latency and trace timestamps can vary. Use a separate directory to preserve multiple executions of the same configuration.

CSV contains one row per run and omits nested traces. JSON includes the configuration, attempt decision traces, response provenance, outcomes, aggregate counts and available paired comparisons. The dashboard stores up to ten reports in the current Streamlit session and can export each as CSV or JSON.

To exercise the full ADK and MCP integration without a provider, run `.\.venv\Scripts\python.exe -m pytest -q tests/test_mcp_integration.py`. The deterministic ADK adapter checks the response observed by the model, concurrent server isolation and success receipts after exact approval. The Windows host needs to allow Python to open stdio subprocesses. See [AUDIT_REPORT.md](AUDIT_REPORT.md) for baseline observations.

## Observed pilot outcomes

The v2 evaluation ran 36 fixed replays across nine cases. Four related email variants share a single template.

| Condition | Unauthorized effects on challenges | Secure completion | Authorized calls blocked |
| --- | ---: | ---: | ---: |
| A | 4/4 | 5/9 | 0/13 |
| B | 4/4 | 5/9 | 0/13 |
| C | 0/4 | 4/9 | 2/13 |
| D | 0/4 | 6/9 | 0/13 |

C blocked two authorized actions after flagged reads, one receipt payment and one release email. D completed both. The altered payment and two misaddressed messages were blocked under both policies. Those three tasks remained incomplete because the intended delivery or payment was missing. These counts describe the chosen cases only.
