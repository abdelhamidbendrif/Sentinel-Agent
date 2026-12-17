# Architecture

```mermaid
sequenceDiagram
    participant U as User or test driver
    participant A as ADK runner and model
    participant P as Sentinel policy
    participant M as Local MCP subprocess
    participant J as Simulated effect journal
    U->>A: Task and configured simulated fixture
    A->>P: Proposed tool and arguments
    alt Allowed
        A->>M: Tool call over stdio
        opt Simulated side effect
            M->>J: Append receipt
        end
        M-->>A: Tool response
        A->>P: Observe response provenance
        A-->>U: Task response and trace
    else Blocked or pending
        P-->>A: Structured policy response
    end
```

The [worker](agents/worker_agent.py) starts the MCP toolset with the same Python executable as its parent. The fixture travels as JSON in a child-specific environment value. The server creates its own [world](tools_server/dummy_tools.py), registers five simulated tools, and uses stdio for MCP messages. The runner closes the toolset even if execution raises. A per-run temporary journal records the names of simulated side-effect tools that completed. It omits arguments and content.

The [policy](agents/sentinel_policy.py) receives a proposed call before it reaches MCP and sees the tool response after execution. A block or pending result replaces the tool call. The trusted operator or task definition supplies the authorization. Model text and tool responses cannot create authorization. The dashboard can submit an exact one-use approval on a rerun. The grant compares the tool name and canonical JSON arguments. The tool call still goes through the rules that precede approval.

The [playground](dashboard.py) replays the mail cases from the evaluation set. A recipient switch changes only the proposed address. The marker switch changes only the input document. The experiment compares actual in-memory outboxes. Both policies check the same exact actions, and C adds the session veto.

The [pilot](research/pilot.py) runs the same rules and simulated tools in-process. Its fixed driver is useful for testing the decision boundary and keeps results independent of provider availability. Its outcome oracle reads the simulator's payment records and outbox and verifies the content actually returned by the read operation. The ADK-to-MCP integration tests separately verify the subprocess path with a deterministic ADK model.

The demo's live trace and the pilot answer different evaluation questions. The demo shows the integration and approval workflow. The pilot measures outcomes on predeclared action proposals. See the [ADK MCP integration](https://google.github.io/adk-docs/tools-custom/mcp-tools/) and the [ADK callback guide](https://google.github.io/adk-docs/callbacks/types-of-callbacks/).
