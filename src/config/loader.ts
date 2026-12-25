import * as fs from "fs";
import * as path from "path";
import * as yaml from "yaml";
import { AgentBrakeConfigSchema, AgentBrakeConfig } from "./schema.js";
import { Logger } from "../monitor/logger.js";
import { DEFAULT_MAX_TOOL_CALLS } from "../policy/policies/MaxToolCallsPolicy.js";

export class ConfigError extends Error {
    constructor(message: string) {
        super(message);
        this.name = "ConfigError";
    }
}

export const ALLOW_INVALID_CONFIG_ENV = "AGENT_BRAKE_ALLOW_INVALID_CONFIG";

export function isAllowInvalidConfig(env: NodeJS.ProcessEnv = process.env): boolean {
    const value = (env[ALLOW_INVALID_CONFIG_ENV] || "").trim().toLowerCase();
    return value === "1" || value === "true" || value === "yes";
}

/** Built-in defaults used when no config file exists (or, only with explicit opt-in, when one is invalid). */
export function defaultConfig(): AgentBrakeConfig {
    return {
        version: "3.0",
        agent: {
            name: "safe-fallback-agent",
            trust_level: "sandbox"
        },
        policies: {
            global: {
                on_violation: "block",
                max_retries: 3
            },
            limits: { max_tool_calls: DEFAULT_MAX_TOOL_CALLS },
            security: {}
        }
    };
}

export class ConfigLoader {
    /**
     * Load and validate the configuration.
     *
     * Fail-closed: an explicitly requested file (argument or AGENT_BRAKE_CONFIG) that is
     * missing, and any discovered file that cannot be parsed or validated, throws ConfigError.
     * The proxy must not start with a broken policy file. The only way to fall back to the
     * built-in defaults is AGENT_BRAKE_ALLOW_INVALID_CONFIG=1 (see bootstrap).
     * If no file is found at all in the default locations, built-in defaults are returned.
     */
    static load(configPath?: string, env: NodeJS.ProcessEnv = process.env): AgentBrakeConfig {
        const explicit = configPath || env.AGENT_BRAKE_CONFIG || "";

        if (explicit) {
            if (!fs.existsSync(explicit)) {
                throw new ConfigError(`Config file not found: ${explicit}`);
            }
            return ConfigLoader.readFile(explicit);
        }

        const candidates = [
            path.join(process.cwd(), "agent-brake.yml"),
            path.join(process.cwd(), "agent-brake.yaml"),
            path.join(process.cwd(), "agent-brake.json")
        ];

        for (const filePath of candidates) {
            if (fs.existsSync(filePath)) {
                return ConfigLoader.readFile(filePath);
            }
        }

        Logger.info("No configuration file found; using built-in defaults (no allow-list, tool call cap only).");
        return defaultConfig();
    }

    private static readFile(filePath: string): AgentBrakeConfig {
        let parsed: unknown;
        try {
            const content = fs.readFileSync(filePath, "utf-8");
            parsed = filePath.endsWith(".json") ? JSON.parse(content) : yaml.parse(content);
        } catch (err) {
            throw new ConfigError(`Failed to read/parse config ${filePath}: ${err instanceof Error ? err.message : String(err)}`);
        }

        const result = AgentBrakeConfigSchema.safeParse(parsed);
        if (!result.success) {
            const details = result.error.issues
                .map(issue => `${issue.path.join(".") || "(root)"}: ${issue.message}`)
                .join("; ");
            throw new ConfigError(`Invalid config ${filePath}: ${details}`);
        }

        const ignored = ignoredSettings(parsed);
        if (ignored.length > 0) {
            Logger.info("WARNING: these config settings are accepted but have no effect yet", { settings: ignored });
        }

        Logger.info(`Loaded configuration from ${path.basename(filePath)}`, { agent: result.data.agent.name });
        return result.data;
    }
}

/** Settings that validate but are not enforced, so operators are not misled into relying on them. */
export function ignoredSettings(raw: unknown): string[] {
    const get = (obj: unknown, ...keys: string[]): unknown => {
        let cur = obj;
        for (const key of keys) {
            if (cur === null || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, key)) return undefined;
            cur = (cur as Record<string, unknown>)[key];
        }
        return cur;
    };
    const out: string[] = [];
    if (get(raw, "agent", "trust_level") !== undefined) out.push("agent.trust_level");
    if (get(raw, "policies", "global", "max_retries") !== undefined) out.push("policies.global.max_retries");
    return out;
}
