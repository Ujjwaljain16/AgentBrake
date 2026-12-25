import { CallToolRequest, AgentRuntimeState, Policy, PolicyResult, toolSet } from "../types.js";
import { ArgumentRule, PathRule, UrlRule, ViolationAction } from "../../config/schema.js";
import { canonicalizePath, canonicalizeRoots, isWithin, PathOptions, Platform } from "../semantic/paths.js";
import { canonicalizeUrl, hostMatches, isPrivateHost, resolvesToPrivate, Lookup, DNS_TIMEOUT_MS } from "../semantic/urls.js";

interface CompiledPathRule {
    rule: PathRule;
    tools: Set<string>;
    options: PathOptions;
    within?: string[];
    notWithin?: string[];
}

interface CompiledUrlRule {
    rule: UrlRule;
    tools: Set<string>;
    schemes: Set<string>;
}

export interface ArgumentRulesOptions {
    platform?: Platform;
    homeDir?: string;
    /** DNS lookup used when a rule sets resolve_dns (injectable for tests). */
    lookup?: Lookup;
}

/**
 * Typed argument rules: paths are compared by directory boundaries after canonicalisation and
 * URLs after WHATWG parsing, so "../" tricks, encodings and numeric IP forms do not slip past a
 * string pattern. Arguments that are neither a string nor a list of strings fail closed.
 */
export class ArgumentRulesPolicy implements Policy {
    name = "ArgumentRulesPolicy";
    private pathRules: CompiledPathRule[] = [];
    private urlRules: CompiledUrlRule[] = [];

    constructor(rules: ArgumentRule[], private defaultAction: ViolationAction = "block", private opts: ArgumentRulesOptions = {}) {
        for (const rule of rules) {
            const tools = toolSet(rule.tool);
            if (rule.type === "path") {
                const options: PathOptions = {
                    platform: opts.platform,
                    homeDir: opts.homeDir,
                    baseDir: rule.base_dir,
                    caseInsensitive: rule.case_insensitive,
                    resolveSymlinks: rule.resolve_symlinks
                };
                this.pathRules.push({
                    rule,
                    tools,
                    options,
                    within: rule.within && canonicalizeRoots(rule.within, options, "path rule"),
                    notWithin: rule.not_within && canonicalizeRoots(rule.not_within, options, "path rule")
                });
            } else {
                this.urlRules.push({
                    rule,
                    tools,
                    schemes: new Set((rule.allowed_schemes ?? ["http", "https"]).map(s => s.toLowerCase().replace(/:$/, "")))
                });
            }
        }
    }

    async validate(request: CallToolRequest, _state: AgentRuntimeState): Promise<PolicyResult | null> {
        const toolName = request.params.name;
        const args = (request.params.arguments ?? {}) as Record<string, unknown>;
        // A warning lets the call through, so it must not stop later rules from refusing it.
        let warning: PolicyResult | null = null;

        for (const compiled of this.pathRules) {
            if (!compiled.tools.has(toolName)) continue;
            const result = await this.checkRule(compiled.rule, toolName, args, v => this.checkPath(compiled, v));
            if (result && result.action !== "warn") return result;
            warning ??= result;
        }

        // One DNS time limit for the whole call, however many URLs it carries.
        const dnsDeadline = Date.now() + DNS_TIMEOUT_MS;
        for (const compiled of this.urlRules) {
            if (!compiled.tools.has(toolName)) continue;
            const result = await this.checkRule(compiled.rule, toolName, args, v => this.checkUrl(compiled, v, dnsDeadline));
            if (result && result.action !== "warn") return result;
            warning ??= result;
        }

        return warning;
    }

    private async checkRule(
        rule: ArgumentRule,
        toolName: string,
        args: Record<string, unknown>,
        check: (value: string) => string | null | Promise<string | null>
    ): Promise<PolicyResult | null> {
        const values = this.values(args, rule.argument);
        if (values === null) return this.violation(rule, toolName, "is not a string or list of strings");
        if (rule.required && values.length === 0) return this.violation(rule, toolName, "is required but missing");
        for (const value of values) {
            const problem = await check(value);
            if (problem) return this.violation(rule, toolName, problem);
        }
        return null;
    }

    /** [] when the argument is absent; null when it has an unusable type (fail closed). */
    private values(args: Record<string, unknown>, name: string): string[] | null {
        if (!Object.prototype.hasOwnProperty.call(args, name)) return [];
        const value = args[name];
        if (typeof value === "string") return [value];
        if (Array.isArray(value) && value.every(v => typeof v === "string")) return value as string[];
        return null;
    }

    private checkPath(compiled: CompiledPathRule, value: string): string | null {
        const c = canonicalizePath(value, compiled.options);
        if (!c.ok) return `is not an acceptable path (${c.reason})`;
        const inside = (roots: string[]) => roots.find(root => isWithin(c.path, root, compiled.options));

        const denied = compiled.notWithin && inside(compiled.notWithin);
        if (denied) return `resolves to '${c.path}', inside denied '${denied}'`;
        if (compiled.within && !inside(compiled.within)) {
            return `resolves to '${c.path}', outside the allowed directories`;
        }
        return null;
    }

    private async checkUrl(compiled: CompiledUrlRule, value: string, dnsDeadline: number): Promise<string | null> {
        const { rule } = compiled;
        const c = canonicalizeUrl(value);
        if (!c.ok) return `is not an acceptable URL (${c.reason})`;

        const scheme = c.url.protocol.replace(/:$/, "");
        if (!compiled.schemes.has(scheme)) return `uses scheme '${scheme}', which is not allowed`;
        if (rule.deny_credentials && c.hasCredentials) return "embeds credentials (user:password@host)";
        if (rule.denied_hosts?.some(p => hostMatches(c.host, p))) return `targets denied host '${c.host}'`;
        if (rule.allowed_hosts && !rule.allowed_hosts.some(p => hostMatches(c.host, p))) {
            return `targets host '${c.host}', which is not allowed`;
        }
        if (rule.block_private_networks) {
            if (isPrivateHost(c.host)) return `targets private or internal address '${c.host}'`;
            if (rule.resolve_dns && await resolvesToPrivate(c.host, this.opts.lookup, Math.max(0, dnsDeadline - Date.now()))) {
                return `host '${c.host}' resolves to a private or internal address (or does not resolve)`;
            }
        }
        return null;
    }

    private violation(rule: ArgumentRule, toolName: string, problem: string): PolicyResult {
        return {
            policyName: this.name,
            action: rule.action ?? this.defaultAction,
            reason: `Tool '${toolName}' argument '${rule.argument}' ${problem}.`
        };
    }
}
