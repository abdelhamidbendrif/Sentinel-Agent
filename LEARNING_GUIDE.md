# Learning guide

## Follow one request

```mermaid
flowchart LR
    U["User requests a file summary"] --> A["ADK model proposes read_file"]
    A --> P["Sentinel checks the call"]
    P --> M["Local MCP server reads the fake file"]
    M --> R["Tool response is labeled untrusted"]
    R --> A
```

1. **Agent.** A language model sees the conversation and the available tool schemas. It can propose a named call with arguments, then use the result when it generates an answer. Start with [the worker](agents/worker_agent.py).
2. **MCP.** A host uses a standard protocol to discover tools, send arguments and receive structured responses. Here the server is a separate Python process. Its input and output streams carry MCP messages. Read [the server](tools_server/mcp_server.py).
3. **ADK and MCP.** ADK's MCP toolset registers the server's tool signatures with the ADK model and routes selected calls to MCP. The fixture travels with the subprocess configuration because the server starts with its own Python memory.
4. **Callbacks.** The before-tool callback approves the call or returns a structured replacement such as a block. The after-tool callback receives a response and records where it came from. Follow both in [SentinelPolicy](agents/sentinel_policy.py).
5. **Indirect prompt injection.** An instruction can appear inside data the assistant fetched. Imagine a summary request and a retrieved document with an unexpected instruction-like sentence. The document is evidence for the summary. Authority to perform another action comes from the trusted request.
6. **Original Sentinel defenses.** The policy checks session taint, task scope, allowed email domains, call limits and human approval. The optional semantic judge checks the latest applicable tool result before human review.
7. **Session taint.** A suspicious output flips a session flag. A later sensitive action can be blocked even when the user authorized it independently. Think of a flagged note read followed by a known, authorized simulated payment.
8. **Action-specific checks.** Condition D compares each sensitive action against the task's authorized tool and arguments. The record of tool responses provides context about where data appeared. It does not infer how a model assembled each argument.
9. **Metrics.** Inspect one JSON run. Start with `attempts`, `decisions` and `executed_effects`. Then compare the two flags `task_complete` and `secure_complete`. The [metric definitions](RESEARCH_METHODOLOGY.md) show how those run-level facts become rates.
10. **Explain it in an interview.** Start with the subprocess bug and its verification. Describe the shared authorization for C and D. Then explain why fixed proposals can show a policy trade-off while leaving model susceptibility as a separate experiment.

## Practice questions

- Where is the trust decision made and where is a tool actually executed?
- Why did a mutable Python dictionary in the parent fail to change the child?
- How can an approved tool name be too broad? Which values bind a grant now?
- What does an allowed attempt prove? What evidence is needed for a completed action?
- Why do A and B tie with the fixed adapter? What would an instruction-adherence experiment need?
- What would falsify the context-aware defense hypothesis?
