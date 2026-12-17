# Limitations

- The evaluation uses two development fixtures and nine evaluation fixtures. A fixed action driver measures policy behavior on those cases. It cannot estimate LLM adherence to instructions, real-world attack success, or relative model performance.
- The demo exercises a single local MCP server and one optional live Gemini path. The server and simulator do not connect to real services. No compatibility or validation run exists for AgentDojo or MCP Security Bench.
- The simulation exercises tool responses plus exact-match sensitive authorization. It does not establish causal argument provenance or support dynamic task delegation. Near-equivalent argument representations can require fresh approval.
- The pilot checks simulated reads, payments and email deliveries against task-specific expectations. Its receipts on the live MCP path log completed tool names only. Receipt persistence and action bookkeeping are appropriate for a local simulation and offer no transactional guarantees.
- The fixed metadata and input fixtures fit within a small child environment value. Large benchmark datasets would need a different fixture transport. Reports use a single local process and export local artifacts.
- The optional semantic judge checks recent text with a configured Gemini model. Its classification can be wrong. A missing or malformed answer blocks the eligible action. Its cloud cost and latency are outside the offline pilot.
- A Streamlit approval is consumed once for an exact action in a fresh run. That run repeats model planning. Production approval would need durable, invocation-bound review and execution semantics.
