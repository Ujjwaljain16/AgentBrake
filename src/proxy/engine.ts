import { AgentRuntimeState, CallToolRequest, Policy, PolicyResult, ToolOutcome, TraceEntry } from "../policy/types.js";
import { Logger } from "../monitor/logger.js";

/** How long one policy may take to decide before the call is refused. */
export const DEFAULT_POLICY_TIMEOUT_MS = 10_000;

export interface Verdict {
    policyName: string;
    action: "block" | "kill" | "request_approval";
    reason: string;
}

export type Decision =
    | { allowed: true; warnings: PolicyResult[] }
    | { allowed: false; verdict: Verdict; trace: TraceEntry[]; error?: unknown };

/**
 * Runs the policy chain in two phases: every policy validates first (no side effects); only if
 * all of them pass does each policy commit (use up rate-limit quota, budget, approval tokens).
 * A refused call therefore costs nothing. Errors, timeouts and unknown actions refuse the call.
 */
export class PolicyEngine {
    constructor(private policies: Policy[], private timeoutMs: number = DEFAULT_POLICY_TIMEOUT_MS) {}

    startSession(): void {
        for (const policy of this.policies) policy.onSessionStart?.();
    }

    async decide(request: CallToolRequest, state: AgentRuntimeState): Promise<Decision> {
        const trace: TraceEntry[] = [];
        const warnings: PolicyResult[] = [];

        for (const policy of this.policies) {
            let result: PolicyResult | null;
            try {
                result = await this.withTimeout(policy.validate(request, state));
            } catch (error) {
                trace.push({ policy: policy.name, verdict: "error" });
                return { allowed: false, trace, error, verdict: { policyName: policy.name, action: "block", reason: "Policy evaluation failed; call blocked." } };
            }

            if (!result) {
                trace.push({ policy: policy.name, verdict: "pass" });
            } else if (result.action === "warn") {
                trace.push({ policy: policy.name, verdict: "warn" });
                warnings.push(result);
            } else {
                const verdict = this.refusal(result);
                trace.push({ policy: policy.name, verdict: verdict.action });
                return { allowed: false, trace, verdict };
            }
        }

        for (const policy of this.policies) {
            try {
                policy.commit?.(request, state);
            } catch (error) {
                return { allowed: false, trace, error, verdict: { policyName: policy.name, action: "block", reason: "Policy failed to record usage; call blocked." } };
            }
        }
        return { allowed: true, warnings };
    }

    /** Feed a real tool outcome to the policies that want it (circuit breaker, flow tracking). */
    observe(outcome: ToolOutcome): void {
        for (const policy of this.policies) {
            try {
                policy.observeResult?.(outcome);
            } catch (err) {
                Logger.info("Policy observeResult failed", { policy: policy.name, error: String(err) });
            }
        }
    }

    isToolVisible(toolName: string): boolean {
        return this.policies.every(policy => {
            try {
                return policy.isToolVisible?.(toolName) ?? true;
            } catch {
                return false; // fail closed: hide
            }
        });
    }

    /** The earliest session deadline any policy sets. */
    deadline(): { policyName: string; at: number } | null {
        let first: { policyName: string; at: number } | null = null;
        for (const policy of this.policies) {
            const at = policy.deadline?.();
            if (typeof at === "number" && Number.isFinite(at) && (first === null || at < first.at)) {
                first = { policyName: policy.name, at };
            }
        }
        return first;
    }

    private refusal(result: PolicyResult): Verdict {
        const { policyName, reason } = result;
        switch (result.action) {
            case "block":
            case "kill":
            case "request_approval":
                return { policyName, action: result.action, reason };
            case "sandbox":
                return { policyName, action: "block", reason: `${reason} (sandbox isolation is not implemented; blocked)` };
            default:
                return { policyName, action: "block", reason: "Unknown policy action; call blocked." };
        }
    }

    /** Messages are decided in order, so a policy that never answers would stall the session. */
    private withTimeout<T>(work: Promise<T>): Promise<T> {
        let timer: NodeJS.Timeout;
        const timeout = new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error(`no decision within ${this.timeoutMs}ms`)), this.timeoutMs);
        });
        return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
    }
}
