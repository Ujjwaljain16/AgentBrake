import { CallToolRequest, AgentRuntimeState, Policy, PolicyResult } from "../types.js";

/** Cap used when nothing else is configured. */
export const DEFAULT_MAX_TOOL_CALLS = 10;

export class MaxToolCallsPolicy implements Policy {
    name = "MaxToolCallsPolicy";
    private maxCalls: number;

    constructor(maxCalls: number) {
        this.maxCalls = maxCalls;
    }

    async validate(_request: CallToolRequest, state: AgentRuntimeState): Promise<PolicyResult | null> {
        if (state.toolCallsCount >= this.maxCalls) {
            return {
                policyName: this.name,
                action: "block",
                reason: `Maximum tool calls limit (${this.maxCalls}) has been reached.`
            };
        }
        return null;
    }
}
