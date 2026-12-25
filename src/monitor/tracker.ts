import { AgentRuntimeState } from "../policy/types.js";

/** Session counters. Constant size however long the session runs; the logs are the record. */
export class RuntimeMonitor {
    private toolCallsCount = 0;
    private violationReason?: string;
    private decisions = 0;
    private counters: Record<string, number> = {};

    getState(): AgentRuntimeState {
        return {
            toolCallsCount: this.toolCallsCount,
            blocked: this.violationReason !== undefined,
            violationReason: this.violationReason,
            trustLevel: "sandbox",
            decisions: this.decisions
        };
    }

    getStats(): Record<string, number> {
        return { forwarded: this.toolCallsCount, ...this.counters };
    }

    incrementToolCalls(): void {
        this.toolCallsCount++;
    }

    setBlocked(reason: string): void {
        this.violationReason = reason;
    }

    logAction(action: string): void {
        this.decisions++;
        const key = action.toLowerCase();
        this.counters[key] = (this.counters[key] ?? 0) + 1;
    }
}
