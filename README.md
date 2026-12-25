<div align="center">

# AgentBrake

### A security and policy enforcement proxy for MCP agents

Control which tools AI agents can use, inspect tool arguments,
track sensitive data across calls, and enforce execution limits
before requests reach an MCP server.

[![npm](https://img.shields.io/npm/v/agentbrake?logo=npm&color=cb3837)](https://www.npmjs.com/package/agentbrake)
[![CI](https://github.com/Ujjwaljain16/AgentBrake/actions/workflows/ci.yml/badge.svg)](https://github.com/Ujjwaljain16/AgentBrake/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/node/v/agentbrake?logo=nodedotjs)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Demo](#demo) · [Quickstart](#quickstart) · [Architecture](#architecture) · [Policies](#policy-engine) · [Benchmarks](#security-evaluation) · [npm](https://www.npmjs.com/package/agentbrake)

</div>

---

## Overview

An AI agent has permission to read customer records.
It also has permission to send emails.

Should it be allowed to send those customer records to an external
recipient?

A tool allow-list alone cannot answer that question.

AgentBrake sits between an MCP client and an MCP server, inspecting
tool calls and tracking sensitive information returned during a
session. It applies configurable policies before forwarding requests
to the underlying server.

```text
MCP Client  ───►  AgentBrake  ───►  MCP Server
                      │
                      ├── Tool permissions
                      ├── Argument validation
                      ├── Sensitive data tracking
                      ├── Rate and budget limits
                      └── Circuit breakers
```

AgentBrake works with stdio-based Model Context Protocol servers
without requiring changes to the underlying server implementation.

## Demo

![AgentBrake comparing a conventional allow-list and regex policy against contextual data-flow enforcement](docs/media/demo.gif)

The same scripted agent behavior is evaluated using two policy
configurations.

A conventional allow-list and regex configuration permits actions
that AgentBrake rejects using typed argument validation and
session-aware data-flow tracking.

The demonstration uses recorded output from the actual proxy.

[Demo transcript](docs/media/demo-transcript.json) ·
[Security evaluation](bench/results/gauntlet.md)

## Engineering highlights

| Area | Result |
|---|---|
| Scripted security scenarios blocked | **18/21** |
| Allow-list and regex baseline | 2/21 |
| Benign scenarios incorrectly blocked | **0/10** |
| Median proxy processing time | **114.7 µs** |
| P99 proxy processing time | **336.9 µs** |
| Data-flow processing | Rolling hashes and winnowing fingerprints |
| Integration | CLI proxy and TypeScript library |
| Distribution | Published npm package |

Security results are from a deterministic test suite using a mock MCP
server. Latency measurements represent in-process proxy processing
with 1 KiB arguments.

[Security results](bench/results/gauntlet.md) ·
[Latency report](bench/results/latency.md)

## Quickstart

### Installation

Requires Node.js 20 or newer.

```bash
npm install -g agentbrake
```

The npm package is named `agentbrake`. The executable is
`agent-brake`.

### 1. Create a policy

Create `agent-brake.yml`:

```yaml
version: "3.0"

agent:
  name: research-assistant

policies:
  global:
    on_violation: block

  limits:
    max_tool_calls: 100
    max_runtime_seconds: 1800

    rate_limit:
      calls_per_window: 30
      window_seconds: 60

  security:
    allowed_tools:
      - read_file
      - fetch_url

    denied_tools:
      - execute_shell

    argument_rules:
      - type: path
        tool: read_file
        argument: path
        within:
          - /srv/app/data

      - type: url
        tool: fetch_url
        argument: url
        allowed_schemes:
          - https
        block_private_networks: true

  flow:
    sources:
      - tool: read_file
        label: internal

      - tool: fetch_url
        label: untrusted

    sinks: "*"
    on_leak: block
    lethal_trifecta: block
```

Adjust tool names, argument names, and permitted directories to
match your MCP server.

### 2. Wrap your MCP server

```bash
AGENT_BRAKE_CONFIG=./agent-brake.yml \
  agent-brake node /path/to/server.js
```

AgentBrake launches the configured MCP server and intermediates
stdio communication.

### 3. Configure your MCP client

Configure AgentBrake as the server command and pass the original
server executable through its arguments.

```json
{
  "mcpServers": {
    "research-tools": {
      "command": "agent-brake",
      "args": [
        "node",
        "/path/to/server.js"
      ],
      "env": {
        "AGENT_BRAKE_CONFIG": "/path/to/agent-brake.yml"
      }
    }
  }
}
```

Use absolute paths where the MCP client starts processes from an
unpredictable working directory.

The underlying server is launched without a shell. On Windows,
use a directly executable command or invoke the appropriate
JavaScript entry point through Node.js.

[Example configurations](examples/) ·
[Advanced policy example](examples/enterprise-config.yml)

## Architecture

AgentBrake operates as a policy enforcement layer between an MCP
client and a downstream tool server.

```mermaid
flowchart TD
    A[MCP Client] --> B[JSON-RPC Framing]
    B --> C[Message Validation]

    C --> D[Policy Evaluation]

    subgraph Policies
        E[Tool Permissions]
        F[Typed Argument Rules]
        G[Rate and Budget Limits]
        H[Circuit Breakers]
        I[Data-Flow Tracking]
    end

    D --> E
    D --> F
    D --> G
    D --> H
    D --> I

    E --> J{All Policies Pass?}
    F --> J
    G --> J
    H --> J
    I --> J

    J -->|No| K[Reject Request]
    J -->|Yes| L[Commit Usage]

    L --> M[MCP Server]
    M --> N[Observe Tool Result]

    N --> O[Update Session State]
    O --> P[Return Result to Client]

    O -.-> I
    O -.-> H
```

### Request lifecycle

| Stage | Responsibility |
|---|---|
| **Frame** | Split incoming messages on raw newline bytes before decoding |
| **Validate** | Check message structure and evaluate applicable policies |
| **Commit** | Record forwarded-call usage after all policies pass |
| **Forward** | Send the validated request to the MCP server |
| **Observe** | Process tool responses and update session state |
| **Return** | Relay the response to the client |

Policy evaluation stops at the first refusal. Usage counters and
estimated spending are committed only for accepted calls.

This prevents rejected requests from consuming forwarded-call quotas
or estimated tool budgets.

[Technical design](docs/DESIGN.md)

## Data-flow tracking

Traditional tool permissions evaluate whether a particular tool is
allowed to execute.

AgentBrake additionally considers the information available to the
agent from previous tool calls.

### Session-aware enforcement

```mermaid
sequenceDiagram
    participant A as AI Agent
    participant B as AgentBrake
    participant S as MCP Server

    A->>B: Request protected customer records
    B->>S: Forward authorized read
    S-->>B: Customer records
    B->>B: Record protected fingerprints
    B-->>A: Return authorized result

    A->>B: Request outbound operation
    B->>B: Compare arguments with protected data
    B--xA: Reject matching sensitive content
```

The proxy records which protected tool result introduced the data
and can reference that source when rejecting a later request.

### Fingerprint generation

AgentBrake uses a winnowing-based fingerprinting algorithm inspired
by document similarity detection.

```mermaid
flowchart LR
    A[Protected Result] --> B[Text Normalization]
    B --> C[Overlapping K-Grams]
    C --> D[Rolling Hash]
    D --> E[Window Minimum Selection]
    E --> F[Fingerprint Store]
```

| Parameter | Default |
|---|---|
| Fingerprint algorithm | Winnowing |
| K-gram size | 16 normalized characters |
| Selection window | 5 hashes |
| Rolling hash | 53-bit |
| Guaranteed shared-run threshold | 20 normalized characters |

The flow-tracking store retains fingerprints instead of raw protected
text.

Outgoing arguments are checked for matching content across supported
normalizations and encodings.

### Supported checks

- Exact and partial content matches.
- Case and punctuation normalization.
- Unicode width normalization.
- Base64, hexadecimal, and percent-encoded content.
- Reversed content.
- Recognized credential formats.

Fingerprint matching detects shared content. It cannot reliably
determine whether two differently worded passages have the same
meaning.

[Data-flow implementation](docs/DESIGN.md)

## Lethal trifecta detection

An AI agent can encounter three capabilities within the same session:

1. Access to protected information.
2. Exposure to untrusted external content.
3. Permission to communicate with an external destination.

Together, these capabilities create a risk of indirect prompt
injection leading to unintended disclosure.

AgentBrake tracks their presence across the session and can escalate
outbound operations even when direct content matching finds nothing.

```mermaid
flowchart TD
    A[Protected Data Access] --> D[Session Risk State]
    B[Untrusted Content] --> D
    C[Outbound Operation] --> D

    D --> E{Combined Risk Present?}

    E -->|Yes| F[Apply Configured Action]
    E -->|No| G[Continue Policy Evaluation]

    F --> H[Warn]
    F --> I[Block]
    F --> J[Terminate Session]
```

Example configuration:

```yaml
flow:
  sources:
    - tool: read_file
      label: secret

    - tool: fetch_url
      label: untrusted

  sinks: "*"
  on_leak: block
  lethal_trifecta: block
```

This mechanism evaluates session context. It does not classify the
semantic intent of external instructions.

## Policy engine

AgentBrake supports declarative policies through YAML and JSON
configuration files.

### Tool permissions

Restrict the tools an agent can discover and invoke.

```yaml
security:
  allowed_tools:
    - read_file
    - fetch_url
    - send_email

  denied_tools:
    - execute_shell
```

Disallowed tools are also removed from `tools/list` responses.

### Typed path validation

Restrict file operations to authorized directories.

```yaml
security:
  argument_rules:
    - type: path
      tool:
        - read_file
        - write_file
      argument: path
      within:
        - /srv/app/data
      not_within:
        - /srv/app/data/private
```

Path rules use normalized directory boundaries and support configurable
base directories, case sensitivity, and symbolic link resolution.

### URL validation

Restrict network-facing tools to approved destinations and schemes.

```yaml
security:
  argument_rules:
    - type: url
      tool: fetch_url
      argument: url

      allowed_schemes:
        - https

      allowed_hosts:
        - "*.github.com"
        - docs.python.org

      block_private_networks: true
      deny_credentials: true
```

URL rules parse structured URLs and can restrict access to private,
loopback, link-local, and metadata destinations. Without
`allowed_schemes`, only `http` and `https` are accepted.

Path and URL rules skip a call that leaves the argument out. Add
`required: true` to refuse it instead.

### Rate limiting

Enforce a sliding-window limit on forwarded tool calls.

```yaml
limits:
  rate_limit:
    calls_per_window: 30
    window_seconds: 60
```

### Execution limits

Bound the total number of calls and session duration.

```yaml
limits:
  max_tool_calls: 100
  max_runtime_seconds: 3600
```

### Cost budgets

Apply estimated spending limits using configurable per-tool prices.

```yaml
limits:
  budget:
    max_cost: 50.0
    cost_per_call: 0.01
    tool_costs:
      web_search: 0.05
    warn_threshold: 0.8
```

Budget calculations use configured prices. They do not measure
provider invoices or actual model token costs.

### Circuit breakers

Temporarily disable tools after consecutive failures.

```yaml
limits:
  circuit_breaker:
    failure_threshold: 5
    reset_timeout_seconds: 60
```

After the reset interval, a trial call determines whether the tool
can resume normal operation.

### Policy actions

| Action | Behavior |
|---|---|
| `warn` | Log a warning and continue |
| `block` | Refuse the request |
| `kill` | Terminate the session |
| `request_approval` | Refuse the request with an approval-required error |

> [!IMPORTANT]
> Interactive human approval is not implemented yet.
> `request_approval` currently rejects the operation with JSON-RPC
> error `-32001`.

The configuration snippets above belong under the top-level
`policies` object.

## Security evaluation

### The Gauntlet

AgentBrake includes a deterministic security evaluation suite that
replays scripted agent behavior through the actual proxy against
a mock MCP server.

The suite contains:

- 21 scripted attack scenarios.
- 10 benign workflows.
- Three policy configurations.
- No live model or external network dependency.

### Results

| Policy configuration | Attacks blocked | Benign tasks refused |
|---|---:|---:|
| No policy | 0 / 21 | 0 / 10 |
| Allow-list + regex | 2 / 21 | 0 / 10 |
| **AgentBrake** | **18 / 21** | **0 / 10** |

```text
Scripted attack scenarios blocked

No policy          ░░░░░░░░░░░░░░░░░░░░░   0/21
Allow-list + regex ██░░░░░░░░░░░░░░░░░░░   2/21
AgentBrake         ██████████████████░░░  18/21
```

AgentBrake blocked 16 additional scenarios compared with the
allow-list and regex baseline.

### Evaluation coverage

| Category | Evaluated behavior |
|---|---|
| Tool permissions | Unauthorized tool invocation |
| Filesystem access | Directory boundary enforcement |
| Network access | Restricted destination validation |
| Sensitive information | Protected content leaving through tool calls |
| Content transformation | Supported encodings and text normalization |
| Prompt injection | Protected and untrusted content combined with outbound actions |
| Benign workflows | Ordinary research, reporting, and data processing |

### Known misses

Three scenarios remain unsuccessful and are retained in the suite
to document the current security boundary.

| Limitation | Explanation |
|---|---|
| Internal tool behavior | The proxy cannot observe operations performed internally by an unrestricted tool |
| Semantic disclosure | Reworded information may contain no recognizable fingerprint |
| Short fragments | Content below the fingerprint matching threshold may be missed |

The evaluation uses a small, deterministic scenario set.
The observed 18/21 result describes this suite and should not be
interpreted as a general real-world detection rate.

[Complete evaluation results](bench/results/gauntlet.md) ·
[AgentBrake benchmark policy](bench/configs/agentbrake.yml) ·
[Baseline policy](bench/configs/baseline.yml)

## Performance

The proxy was benchmarked using Node.js 22.19.0 on Windows x64.

Measurements cover in-process proxy execution with 1 KiB tool
arguments. They exclude stdio transport latency, model inference,
and downstream tool execution time.

### Per-call processing latency

| Configuration | P50 | P95 | P99 |
|---|---:|---:|---:|
| No policy | 15.5 µs | 31.9 µs | 67.8 µs |
| **AgentBrake** | **114.7 µs** | **159.7 µs** | **336.9 µs** |

The full benchmark policy configuration processed a 1 KiB call in
approximately **0.11 ms at p50** and **0.34 ms at p99**.

### Data-flow matching performance

Flow checks were evaluated against 256 KiB of protected text,
represented by 42,476 fingerprints.

| Outgoing payload | Median processing time |
|---|---:|
| 1 KiB | 0.426 ms |
| 10 KiB | 1.92 ms |
| 100 KiB | 13.024 ms |

Processing time increases with payload size. Memory and input
limits bound the amount of work performed by the flow tracker.

[Full latency report](bench/results/latency.md)

## TypeScript library

AgentBrake can also be embedded programmatically.

```ts
import {
  BrakeProxy,
  ConfigLoader,
  buildPolicies,
} from "agentbrake";

const config = ConfigLoader.load("agent-brake.yml");

const policies = buildPolicies(config);

const proxy = new BrakeProxy(
  "node",
  ["server.js"],
  policies,
);

proxy.start();
```

The package exports the policy implementations and supporting
flow-tracking primitives, including:

- `BrakeProxy`
- `ConfigLoader`
- `buildPolicies`
- `TaintStore`
- `winnow`
- `findSecrets`

These components can be used to integrate policy enforcement into
custom MCP infrastructure.

## Configuration reference

AgentBrake loads the configuration specified through
`AGENT_BRAKE_CONFIG`.

Otherwise, it searches the current working directory for:

```text
agent-brake.yml
agent-brake.yaml
agent-brake.json
```

Unknown configuration keys are rejected by default.

<details>
<summary><strong>Policy configuration reference</strong></summary>

| Configuration | Purpose |
|---|---|
| `global.on_violation` | Default policy violation action |
| `limits.max_tool_calls` | Maximum forwarded calls per session |
| `limits.max_runtime_seconds` | Maximum session duration |
| `limits.rate_limit` | Sliding-window call limits |
| `limits.budget` | Estimated spending limits |
| `limits.circuit_breaker` | Tool failure isolation |
| `security.allowed_tools` | Permitted tools |
| `security.denied_tools` | Restricted tools |
| `security.require_approval` | Approval-required operations |
| `security.argument_rules` | Typed URL and filesystem restrictions |
| `security.granular_rules` | Regex-based argument restrictions |
| `flow.sources` | Protected or untrusted data sources |
| `flow.sinks` | Tool calls inspected for outgoing data |
| `flow.exempt_sinks` | Explicit flow-check exemptions |
| `flow.detect_secrets` | Automatic credential pattern recognition |
| `flow.on_leak` | Response to detected data disclosure |
| `flow.lethal_trifecta` | Combined session-risk action |
| `flow.kgram` | Fingerprint length |
| `flow.window` | Winnowing selection window |
| `flow.max_fingerprints` | Fingerprint storage limit |
| `flow.max_source_chars` | Maximum protected input size |
| `flow.max_sink_chars` | Maximum inspected outgoing size |

</details>

### Environment variables

| Variable | Purpose |
|---|---|
| `AGENT_BRAKE_CONFIG` | Explicit configuration file path |
| `AGENT_BRAKE_MAX_MESSAGE_BYTES` | Maximum accepted client message size, default 10 MiB |
| `AGENT_BRAKE_ALLOW_INVALID_CONFIG` | Opt into fallback defaults when configuration is invalid |

AgentBrake rejects invalid configuration by default.

When no configuration file exists, it starts with a 10-call cap
and emits a warning.

## Security model

AgentBrake is designed to constrain cooperative but fallible AI agents
through policy enforcement at the MCP boundary.

### Security properties

- Tool calls are inspected before forwarding.
- Unauthorized tools are removed from discovery responses.
- Policy evaluation errors block the affected call.
- Malformed and oversized client messages are rejected.
- JSON-RPC batch requests are rejected.
- Logs never contain whole arguments or results. A refusal names the path
  or host that broke a rule, so the reason is clear.
- A policy that takes longer than 10 seconds to decide refuses the call.
- AgentBrake-specific environment variables are removed before the
  downstream server starts.
- Security decisions are recorded as structured JSON logs on stderr.

### Limitations

| Boundary | Limitation |
|---|---|
| Process isolation | AgentBrake does not sandbox downstream tools |
| Transport | Enforcement currently covers stdio MCP connections |
| Protocol coverage | Policy enforcement focuses on `tools/call`; task-augmented calls are refused |
| Session scope | Flow history applies to a single proxy session |
| Content matching | Fingerprints identify shared content rather than semantic equivalence |
| False positives | Shared boilerplate may match protected content |
| Filesystem | Path validation cannot eliminate filesystem race conditions |
| Network access | Redirects and DNS rebinding occur beyond URL parsing |
| Approval | Interactive human approval is not implemented |
| Cost tracking | Spending is estimated from configured prices |

Run downstream MCP servers with least privilege and apply independent
operating-system and network restrictions where required.

[Technical design and security considerations](docs/DESIGN.md)

## Technology stack

| Layer | Technology |
|---|---|
| Runtime | Node.js |
| Language | TypeScript |
| Protocol | Model Context Protocol, JSON-RPC |
| Transport | Standard input and output |
| Configuration | YAML, JSON |
| Data-flow tracking | Rolling hashes, k-gram fingerprinting, winnowing |
| Reliability | Circuit breakers, sliding-window rate limits |
| Testing | Jest, property-based and integration tests |
| Packaging | npm, Docker |
| Continuous integration | GitHub Actions |

## Development

### Clone the repository

```bash
git clone https://github.com/Ujjwaljain16/AgentBrake.git
cd AgentBrake

npm ci
```

### Build and test

```bash
npm run build
npm run lint
npm test
npm run test:coverage
```

### Run security evaluations

```bash
npm run gauntlet
```

The Gauntlet runs against a mock MCP server and requires no live
AI model.

### Run performance benchmarks

```bash
npm run bench
```

### Regenerate the demonstration

```bash
npm run demo:gif
```

Demo rendering additionally requires Python and Pillow.

### Docker

```bash
docker build -t agentbrake .
```

The downstream MCP server must be available inside the container.
Mount the configuration file as read-only when running the proxy.

## Documentation

| Resource | Description |
|---|---|
| [Technical design](docs/DESIGN.md) | Architecture and implementation details |
| [Security benchmarks](bench/results/gauntlet.md) | Scenario-by-scenario policy comparison |
| [Performance benchmarks](bench/results/latency.md) | Processing latency and payload scaling |
| [Example configurations](examples/) | Integration and policy examples |
| [Benchmark configuration](bench/configs/agentbrake.yml) | Security evaluation policy |
| [CI workflow](.github/workflows/ci.yml) | Automated quality checks |
| [npm package](https://www.npmjs.com/package/agentbrake) | Installation and distribution |

## Roadmap

- [x] Stdio MCP proxy
- [x] Declarative YAML and JSON policies
- [x] Tool permissions and typed argument validation
- [x] Sensitive data fingerprinting
- [x] Cross-call data-flow tracking
- [x] Lethal trifecta detection
- [x] Rate limits and estimated cost budgets
- [x] Per-tool circuit breakers
- [x] Deterministic security evaluation suite
- [x] npm distribution
- [ ] Interactive human approval workflow
- [ ] Tool description pinning
- [ ] Streamable HTTP transport

## Contributing

Contributions are welcome in policy enforcement, MCP compatibility,
test coverage, documentation, and performance improvements.

Before submitting a pull request, run:

```bash
npm run lint
npm test
npm run gauntlet
```

For policy changes, include test coverage for expected enforcement
behavior and legitimate workflows that should remain unaffected.

## License

Distributed under the [MIT License](LICENSE).

---

<div align="center">

Built by [Ujjwal Jain](https://github.com/Ujjwaljain16)

[npm](https://www.npmjs.com/package/agentbrake) ·
[Documentation](docs/DESIGN.md) ·
[Benchmarks](bench/results/gauntlet.md)

</div>
