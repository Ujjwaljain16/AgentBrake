import { PolicyEngine } from "./engine.js";
import { Logger } from "../monitor/logger.js";

const MAX_TRACKED = 10_000;

type RequestId = string | number;
type Message = Record<string, unknown>;

export function isRequestId(id: unknown): id is RequestId {
    return typeof id === "string" || typeof id === "number";
}

/**
 * Matches server responses to the requests they answer: tool results are shown to the policies
 * and tools/list results lose the tools policy would refuse.
 */
export class ResponseTracker {
    private calls = new Map<string, { toolName: string; args: Record<string, unknown> }>();
    private toolLists = new Map<string, true>();

    constructor(private engine: PolicyEngine) {}

    isInFlight(id: RequestId): boolean {
        return this.calls.has(String(id));
    }

    trackCall(id: RequestId, toolName: string, args: Record<string, unknown>): void {
        this.remember(this.calls, id, { toolName, args });
    }

    trackToolList(id: RequestId): void {
        this.remember(this.toolLists, id, true);
    }

    /** Process one server message or batch. Returns the replacement to relay, or null if unchanged. */
    process(message: unknown): unknown {
        if (!Array.isArray(message)) return this.processOne(message);
        const replaced = message.map(item => this.processOne(item));
        return replaced.some(r => r !== null) ? message.map((item, i) => replaced[i] ?? item) : null;
    }

    private processOne(item: unknown): Message | null {
        if (item === null || typeof item !== "object" || Array.isArray(item)) return null;
        const msg = item as Message;
        if (!isRequestId(msg.id) || (msg.result === undefined && msg.error === undefined)) return null;
        // Servers may echo a numeric id as a string, so ids are compared by their text.
        const key = String(msg.id);
        this.observe(key, msg);
        return this.filterToolList(key, msg);
    }

    private observe(key: string, msg: Message): void {
        const call = this.calls.get(key);
        if (call === undefined) return;
        this.calls.delete(key);

        const result = msg.result as Record<string, unknown> | null | undefined;
        const success = msg.error === undefined && result?.isError !== true;
        this.engine.observe({ ...call, success, result: msg.result, error: msg.error });
    }

    private filterToolList(key: string, msg: Message): Message | null {
        if (!this.toolLists.delete(key)) return null;
        const result = msg.result as Record<string, unknown> | null | undefined;
        if (!result || !Array.isArray(result.tools)) return null;

        const visible = result.tools.filter(tool => {
            const name = (tool as Record<string, unknown> | null)?.name;
            return typeof name === "string" && this.engine.isToolVisible(name);
        });
        if (visible.length === result.tools.length) return null;

        Logger.logEvent("TOOLS_HIDDEN", { hidden: result.tools.length - visible.length, shown: visible.length });
        return { ...msg, result: { ...result, tools: visible } };
    }

    /** Bounded, because a request the server never answers would otherwise stay forever. */
    private remember<V>(map: Map<string, V>, id: RequestId, value: V): void {
        if (map.size >= MAX_TRACKED) {
            const oldest = map.keys().next().value;
            if (oldest !== undefined) map.delete(oldest);
        }
        map.set(String(id), value);
    }
}
