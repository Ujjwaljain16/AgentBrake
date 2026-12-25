import { AgentBrakeConfig } from "../config/schema.js";
import { ConfigLoader, ConfigError, defaultConfig, isAllowInvalidConfig } from "../config/loader.js";
import { Logger } from "../monitor/logger.js";
import { Policy } from "../policy/types.js";
import { MaxToolCallsPolicy, DEFAULT_MAX_TOOL_CALLS } from "../policy/policies/MaxToolCallsPolicy.js";
import { AllowedToolsPolicy } from "../policy/policies/AllowedToolsPolicy.js";
import { DeniedToolsPolicy } from "../policy/policies/DeniedToolsPolicy.js";
import { MaxRuntimePolicy } from "../policy/policies/MaxRuntimePolicy.js";
import { GranularAccessPolicy } from "../policy/policies/GranularAccessPolicy.js";
import { RateLimitPolicy } from "../policy/policies/RateLimitPolicy.js";
import { ApprovalPolicy } from "../policy/policies/ApprovalPolicy.js";
import { CircuitBreakerPolicy } from "../policy/policies/CircuitBreakerPolicy.js";
import { BudgetPolicy } from "../policy/policies/BudgetPolicy.js";
import { ArgumentRulesPolicy } from "../policy/policies/ArgumentRulesPolicy.js";
import { FlowPolicy } from "../policy/policies/FlowPolicy.js";
import { Platform } from "../policy/semantic/paths.js";
import { DEFAULT_MAX_MESSAGE_BYTES } from "./interceptor.js";

export interface BuildOptions {
    /** Path semantics for path rules and flow sources (default: the host platform). */
    platform?: Platform;
    /** Home directory used to expand "~" (default: the current user's). */
    homeDir?: string;
}

/** Build the policy chain from a validated config. Throws if any policy (e.g. a regex) is invalid. */
export function buildPolicies(config: AgentBrakeConfig, options: BuildOptions = {}): Policy[] {
    const { limits, security, global } = config.policies;
    const policies: Policy[] = [];

    // Explicit undefined checks: a limit of 0 is a real (very strict) limit, not "unset".
    if (limits.max_tool_calls !== undefined) {
        policies.push(new MaxToolCallsPolicy(limits.max_tool_calls));
    }
    if (limits.max_runtime_seconds !== undefined) {
        policies.push(new MaxRuntimePolicy(limits.max_runtime_seconds));
    }
    if (limits.rate_limit) {
        policies.push(new RateLimitPolicy(limits.rate_limit.calls_per_window, limits.rate_limit.window_seconds));
    }
    if (security.denied_tools) {
        policies.push(new DeniedToolsPolicy(security.denied_tools));
    }
    if (security.allowed_tools) {
        policies.push(new AllowedToolsPolicy(security.allowed_tools));
    }
    if (security.granular_rules?.length) {
        const defaultAction = global?.on_violation ?? "block";
        policies.push(new GranularAccessPolicy(
            security.granular_rules.map(rule => ({ ...rule, action: rule.action ?? defaultAction }))
        ));
    }
    // Before the argument rules: resolve_dns looks host names up, which would send out a secret
    // hidden in one before flow tracking had a chance to refuse the call.
    if (config.policies.flow) {
        policies.push(new FlowPolicy(config.policies.flow, options));
    }
    if (security.argument_rules?.length) {
        policies.push(new ArgumentRulesPolicy(security.argument_rules, global?.on_violation ?? "block", options));
    }
    if (security.require_approval) {
        policies.push(new ApprovalPolicy(security.require_approval));
    }
    if (limits.circuit_breaker) {
        policies.push(new CircuitBreakerPolicy(
            limits.circuit_breaker.failure_threshold,
            limits.circuit_breaker.reset_timeout_seconds
        ));
    }
    if (limits.budget) {
        const { max_cost, tool_costs, cost_per_call, warn_threshold, currency } = limits.budget;
        policies.push(new BudgetPolicy(
            max_cost,
            Object.entries(tool_costs ?? {}).map(([tool, costPerCall]) => ({ tool, costPerCall })),
            cost_per_call,
            warn_threshold,
            currency
        ));
    }

    if (policies.length === 0) {
        Logger.info(`WARNING: the configuration enables no policies; applying a ${DEFAULT_MAX_TOOL_CALLS}-call limit.`);
        policies.push(new MaxToolCallsPolicy(DEFAULT_MAX_TOOL_CALLS));
    }
    return policies;
}

/** Client message size limit from the environment. A value that is not a byte count stops startup. */
export function maxMessageBytes(env: NodeJS.ProcessEnv = process.env): number {
    const raw = env.AGENT_BRAKE_MAX_MESSAGE_BYTES?.trim();
    if (!raw) return DEFAULT_MAX_MESSAGE_BYTES;
    if (!/^[1-9]\d*$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
        throw new ConfigError(`AGENT_BRAKE_MAX_MESSAGE_BYTES must be a positive whole number of bytes, got '${raw}'`);
    }
    return Number(raw);
}

/**
 * Load config and build policies, failing closed: any config error propagates (ConfigError)
 * unless AGENT_BRAKE_ALLOW_INVALID_CONFIG is set, in which case a loud warning is logged and
 * the built-in defaults are used instead.
 */
export function bootstrap(env: NodeJS.ProcessEnv = process.env): { config: AgentBrakeConfig; policies: Policy[] } {
    try {
        const config = ConfigLoader.load(undefined, env);
        return { config, policies: buildPolicies(config) };
    } catch (err) {
        if (!isAllowInvalidConfig(env)) {
            throw err instanceof Error ? err : new ConfigError(String(err));
        }
        Logger.info("WARNING: configuration is invalid but AGENT_BRAKE_ALLOW_INVALID_CONFIG is set; running with built-in defaults, NOT your policies.", {
            error: err instanceof Error ? err.message : String(err)
        });
        const config = defaultConfig();
        return { config, policies: buildPolicies(config) };
    }
}
