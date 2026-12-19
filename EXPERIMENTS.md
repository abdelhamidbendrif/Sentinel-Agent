# Experiments

## Reproduce the published pilot

The offline replay uses the Python standard library. The original run used Python 3.12.3 on Windows. From a new PowerShell directory, run

```powershell
git -c core.autocrlf=false clone --branch research-v2 --single-branch https://github.com/abdelhamidbendrif/Sentinel-Agent.git
Set-Location Sentinel-Agent
git switch --detach b0ac4a45de8f124044f914260aa5c11ab55000b4
py -3.12 -m venv --without-pip .venv
.\.venv\Scripts\python.exe -E -s -m research.pilot --split eval --condition A B C D --repeats 1 --output results/eval
```

Compare the generated files with the published [CSV](evidence/pilot-59019ecae5440bbf.csv) and [JSON](evidence/pilot-59019ecae5440bbf.json) on the research-v2 branch. The branch contains the evidence in a follow-up commit. The detached checkout above pins the exact implementation used to generate it. Run `git switch research-v2` to view the evidence locally. Different Python patch versions or source line endings can change the identifier. Ignore latency and timestamps when comparing outcomes.

Each of the nine tasks runs once under each of four conditions. Fixed Python proposals drive the simulator directly. No provider key, model inference or MCP server is involved. A and B use identical proposals. C and D check exact authorization, and C adds the session veto. The 13 authorized calls comprise nine reads and four matching writes. Four challenges propose unauthorized writes. Related templates and exact-match permissions limit generalization. See [methodology](RESEARCH_METHODOLOGY.md).

## Other runs

From the repository root, run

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
