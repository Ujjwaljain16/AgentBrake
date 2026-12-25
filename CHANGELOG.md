# Changelog

## 2.1.0 (2026-12-25)

### Security

- Data leaving in base64 or hex that is joined to other text, such as a URL path,
  is detected, and so are hex dumps. Arguments that decode to more than can be checked are refused.
- Short results, embedded blobs, error replies, batched replies and replies with a string id are tracked.
- A `warn` rule no longer stops later rules from refusing the call.
- Directories whose name starts with two dots are matched by path rules.
- Credential detection runs in linear time, finds quoted keys such as `"api_key": "..."`, and cannot
  be exhausted by decoys.
- Regex rules have a time limit per match.
- URL rules refuse ambiguous URLs and recognise more private addresses. Flow tracking runs before DNS
  lookups.
- Once tracked data has been evicted from the fingerprint store, sink calls are refused.
- Task-augmented calls, null ids and ids already in flight are refused.
- A `kill` no longer waits for the client to read the reply and always exits non-zero.

### Fixed

- The circuit breaker lets a single trial call through when half-open.
- A policy that never answers no longer stalls the session.
- Internal errors are answered with the id of the call.
- Slow clients and servers no longer make memory grow.
- The server is stopped when the proxy receives a signal or the client disconnects.
- Demos wait for the server, match replies by id, and fail when a call gets no answer.

### Added

- `required` for path and URL rules.
- `PolicyEngine` and `maxMessageBytes` exports, and a `policyTimeoutMs` proxy option.

### Changed

- URL rules accept only `http` and `https` unless `allowed_schemes` is set.
- Path comparison ignores case on macOS by default.
- An invalid `AGENT_BRAKE_MAX_MESSAGE_BYTES` refuses to start.
- `WEBHOOK_URL` and `SLACK_WEBHOOK_URL` are passed on to the server.
- The MCP SDK is no longer a runtime dependency.
- `RuntimeMonitor` no longer has `updateTrust`, `reset` or `getHistory`.

## 2.0.1 (2026-11-17)

- Documentation: rewritten README and a new design document (`docs/DESIGN.md`).
- Removed unused webhook notifier and demo modules from the package.

## 2.0.0 (2026-11-17)

### Added

- Secret-flow tracking (`policies.flow`): protected results and detected credentials are
  fingerprinted, and calls that would send that data out, also when encoded, reversed or
  reformatted, are refused with the source named.
- Lethal-trifecta check: outgoing calls are escalated once a session holds protected data and has
  taken in untrusted content.
- Typed argument rules (`security.argument_rules`) for paths and URLs.
- `tools/list` responses omit tools that policy would refuse.
- Decision traces on every refusal.
- Budget `cost_per_call` and per-tool `tool_costs`; `warn_threshold` and `currency` take effect.
- `global.on_violation` sets the default action for rules.
- Library entry point exporting the proxy, policies and flow-tracking primitives.
- Gauntlet attack benchmark, latency benchmark and demo recorder under `bench/`.

### Fixed

- Calls refused by a later policy no longer consume rate-limit, budget or approval state.
- `max_runtime_seconds` is enforced by a timer from session start.
- Approval keys no longer depend on argument order.
- Runtime history is bounded and log lines no longer grow during a session.
- The circuit breaker reopens after a failed trial call.
- Rate-limit errors report the real retry time.

### Changed

- **Breaking:** requires Node.js 20 or later.
- **Breaking:** `require("agentbrake")` loads the library instead of starting the CLI. The
  `agent-brake` command is unchanged.
- **Breaking:** `Policy.observeResult` receives a `ToolOutcome`; usage is recorded in the new
  `commit()` hook; `AgentRuntimeState` no longer has `estimatedCost` or `history`.
- Settings that are accepted but not enforced log a warning at startup.

## 1.0.0 (2026-02-10)

- Initial release: stdio MCP proxy with allow and deny lists, regex argument rules, call, runtime,
  rate and budget limits, circuit breaker, and fail-closed configuration.
