import * as vm from "vm";

/**
 * Guard rails for operator-supplied regular expressions.
 *
 * Patterns are matched against text an attacker may control, so catastrophic backtracking
 * (ReDoS) has to be contained. Obvious nested quantifiers are rejected at startup; anything
 * subtler, such as (a|aa)+, is cut off by the time limit in testWithin().
 */

export const MAX_PATTERN_LENGTH = 512;

// A group whose body contains a quantifier and which is itself quantified: (a+)+ (.*)* (a|b*){2,}
const NESTED_QUANTIFIER = /\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})/;

export function compileSafeRegex(pattern: string): RegExp {
    if (typeof pattern !== "string") {
        throw new Error("Regex pattern must be a string");
    }
    if (pattern.length > MAX_PATTERN_LENGTH) {
        throw new Error(`Regex pattern too long (${pattern.length} > ${MAX_PATTERN_LENGTH} characters)`);
    }
    if (NESTED_QUANTIFIER.test(pattern)) {
        throw new Error(`Regex pattern rejected as potentially catastrophic (nested quantifiers): ${pattern}`);
    }
    try {
        return new RegExp(pattern);
    } catch (err) {
        throw new Error(`Invalid regex pattern '${pattern}': ${err instanceof Error ? err.message : String(err)}`);
    }
}

export const REGEX_TIMEOUT_MS = 100;

const sandbox = vm.createContext({ regex: /x/, text: "" });
const runTest = new vm.Script("regex.test(text)");

/** regex.test(text) with a time limit. Throws when it is exceeded, which refuses the call. */
export function testWithin(regex: RegExp, text: string, timeoutMs: number = REGEX_TIMEOUT_MS): boolean {
    sandbox.regex = regex;
    sandbox.text = text;
    return runTest.runInContext(sandbox, { timeout: timeoutMs }) as boolean;
}
