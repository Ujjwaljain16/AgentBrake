import { spawn, ChildProcess } from "child_process";
import { Readable, Writable } from "stream";
import { RuntimeMonitor } from "../monitor/tracker.js";
import { Logger } from "../monitor/logger.js";
import { Policy, TraceEntry, toolCallRequest } from "../policy/types.js";
import { MaxToolCallsPolicy, DEFAULT_MAX_TOOL_CALLS } from "../policy/policies/MaxToolCallsPolicy.js";
import { LineFramer, FrameEvent } from "./framing.js";
import { PolicyEngine, Verdict } from "./engine.js";
import { ResponseTracker, isRequestId } from "./responses.js";

export const DEFAULT_MAX_MESSAGE_BYTES = 10 * 1024 * 1024;
export const DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
/** setTimeout overflows above this many milliseconds (~24.8 days). */
const MAX_TIMER_MS = 2_147_483_647;
/** How long a killed session waits for its last reply and the server's shutdown. */
const KILL_GRACE_MS = 500;
/** Client messages waiting for a decision before reading is paused. */
const MAX_QUEUED = 1000;

const TOOL_CALL_METHODS = new Set(["tools/call", "call_tool"]);
const TOOL_LIST_METHODS = new Set(["tools/list", "list_tools"]);

// JSON-RPC error codes
const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const INVALID_PARAMS = -32602;
const POLICY_ERROR = -32000;
const APPROVAL_ERROR = -32001;

type JsonRpcId = string | number | null;

export interface BrakeProxyOptions {
    /** Client -> proxy stream (default: process.stdin). */
    input?: Readable;
    /** Proxy -> client stream (default: process.stdout). */
    output?: Writable;
    /** Child process factory (default: child_process.spawn without a shell). */
    spawnFn?: (command: string, args: string[]) => ChildProcess;
    /** Max size of one client->server line before it is rejected (default 10 MiB). */
    maxMessageBytes?: number;
    /** Max size of one server->client line before it is dropped (default 64 MiB). */
    maxResponseBytes?: number;
    /** Max time one policy may take to decide before the call is refused (default 10 s). */
    policyTimeoutMs?: number;
    /** Called instead of process.exit (for tests). */
    exit?: (code: number) => void;
    /** Clock (for tests). */
    now?: () => number;
}

/** Environment for the wrapped server: everything except AgentBrake's own settings. */
export function childEnvironment(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
    return Object.fromEntries(Object.entries(env).filter(([key]) => !/^AGENT_BRAKE_/i.test(key)));
}

export class BrakeProxy {
    private child: ChildProcess | null = null;
    private monitor = new RuntimeMonitor();
    private engine: PolicyEngine;
    private responses: ResponseTracker;
    private input: Readable;
    private output: Writable;
    private exit: (code: number) => void;
    private now: () => number;
    private clientFramer: LineFramer;
    private serverFramer: LineFramer;
    private queue: Promise<void> = Promise.resolve();
    private queued = 0;
    private serverBusy = false;
    private terminating = false;
    private deadlineTimer: NodeJS.Timeout | null = null;

    constructor(
        private targetCommand: string,
        private targetArgs: string[],
        policies: Policy[] = [],
        private options: BrakeProxyOptions = {}
    ) {
        this.engine = new PolicyEngine(
            policies.length > 0 ? policies : [new MaxToolCallsPolicy(DEFAULT_MAX_TOOL_CALLS)],
            options.policyTimeoutMs
        );
        this.responses = new ResponseTracker(this.engine);
        this.input = options.input ?? process.stdin;
        this.output = options.output ?? process.stdout;
        this.exit = options.exit ?? ((code: number) => process.exit(code));
        this.now = options.now ?? Date.now;
        this.clientFramer = new LineFramer(options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES);
        this.serverFramer = new LineFramer(options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES);
    }

    /** Counters for observability and tests (forwarded calls, blocks, warnings, ...). */
    getStats(): Record<string, number> {
        return this.monitor.getStats();
    }

    start(): void {
        this.engine.startSession();

        // No shell: the target command and args are passed verbatim, never interpreted.
        this.child = this.options.spawnFn
            ? this.options.spawnFn(this.targetCommand, this.targetArgs)
            : spawn(this.targetCommand, this.targetArgs, {
                stdio: ["pipe", "pipe", "inherit"],
                shell: false,
                env: childEnvironment(),
                windowsHide: true
            });

        if (!this.child.stdin || !this.child.stdout) {
            throw new Error("Failed to spawn child process with pipes.");
        }

        const child = this.child;
        const childIn = this.child.stdin;
        const childOut = this.child.stdout;
        this.armDeadline();

        child.on("error", (err) => {
            Logger.info("Failed to run target server; exiting.", { error: err.message });
            this.exit(1);
        });
        childIn.on("error", (err) => {
            // Child closed its stdin (EPIPE etc.); nothing more can be forwarded.
            Logger.info("Target server stdin error", { error: err.message });
        });
        childIn.on("drain", () => {
            this.serverBusy = false;
            this.updateFlow();
        });
        this.output.on("error", (err) => {
            Logger.info("Client stopped reading; stopping the session.", { error: err.message });
            this.stop(1);
        });
        this.output.on("drain", () => childOut.resume());

        this.input.on("data", (data: Buffer | string) => {
            if (this.terminating) return;
            // Framing is synchronous; policy evaluation is serialised through the queue so
            // messages are decided and forwarded strictly in arrival order.
            this.enqueue(this.clientFramer.push(data));
        });

        this.input.on("error", (err) => {
            Logger.info("Client input failed; stopping the session.", { error: err.message });
            this.stop(1);
        });

        this.input.on("end", () => {
            this.enqueue(this.clientFramer.end());
            this.queue = this.queue.then(() => {
                childIn.end();
            });
        });

        childOut.on("data", (data: Buffer | string) => {
            for (const event of this.serverFramer.push(data)) {
                this.handleServerEvent(event);
            }
        });

        child.on("close", (code) => {
            if (this.terminating) return; // terminate() picks the exit code
            if (this.deadlineTimer) clearTimeout(this.deadlineTimer);
            for (const event of this.serverFramer.end()) {
                this.handleServerEvent(event);
            }
            this.exit(code ?? 1);
        });
    }

    /** Stop the server and exit, without answering anything. Used for signals and a lost client. */
    stop(code: number): void {
        this.terminate(code, replied => replied());
    }

    // ---- client -> server ---------------------------------------------------------------

    private enqueue(events: FrameEvent[]): void {
        for (const event of events) {
            this.queued++;
            this.queue = this.queue.then(async () => {
                try {
                    if (!this.terminating) await this.handleClientEvent(event);
                } catch (err) {
                    this.failClosed(null, err);
                } finally {
                    this.queued--;
                    this.updateFlow();
                }
            });
        }
        this.updateFlow();
    }

    /** Stop reading from the client while the server or the policies cannot keep up. */
    private updateFlow(): void {
        const shouldPause = this.serverBusy || this.queued >= MAX_QUEUED;
        if (shouldPause !== this.input.isPaused()) {
            if (shouldPause) this.input.pause();
            else this.input.resume();
        }
    }

    /** Anything unexpected on the enforcement path refuses the message. */
    private failClosed(id: JsonRpcId | undefined, err: unknown): void {
        Logger.info("Internal error while enforcing policy; message dropped", {
            error: err instanceof Error ? err.message : String(err)
        });
        this.writeError(id, INVALID_REQUEST, "[AgentBrake] BLOCK: internal error while enforcing policy");
    }

    private async handleClientEvent(event: FrameEvent): Promise<void> {
        if (event.type === "invalid") {
            const why = event.reason === "too_long" ? "message exceeds size limit" : "message is not valid UTF-8";
            Logger.info("Rejected client message", { reason: event.reason });
            this.writeError(null, PARSE_ERROR, `[AgentBrake] BLOCK: ${why}`);
            return;
        }
        await this.handleClientLine(event.line);
    }

    private async handleClientLine(line: string): Promise<void> {
        if (!line.trim()) return;

        let message: unknown;
        try {
            message = JSON.parse(line);
        } catch {
            Logger.info("Rejected unparseable client message", { length: line.length });
            this.writeError(null, PARSE_ERROR, "[AgentBrake] BLOCK: message is not valid JSON");
            return;
        }

        if (Array.isArray(message)) {
            Logger.info("Rejected JSON-RPC batch");
            this.writeError(null, INVALID_REQUEST, "[AgentBrake] BLOCK: JSON-RPC batches are not supported");
            return;
        }

        if (message === null || typeof message !== "object") {
            this.writeError(null, INVALID_REQUEST, "[AgentBrake] BLOCK: message is not a JSON-RPC object");
            return;
        }

        const msg = message as Record<string, unknown>;
        const has = (key: string) => Object.prototype.hasOwnProperty.call(msg, key);
        const id = isRequestId(msg.id) ? msg.id : null;

        if (msg.method === undefined) {
            // Only a well-formed response to a server->client request may pass without a method.
            const isResponse = has("id") && (has("result") || has("error"));
            if (!isResponse) {
                this.writeError(id, INVALID_REQUEST, "[AgentBrake] BLOCK: unrecognised JSON-RPC message");
                return;
            }
            this.forward(msg);
            return;
        }

        if (typeof msg.method !== "string") {
            this.writeError(id, INVALID_REQUEST, "[AgentBrake] BLOCK: method must be a string");
            return;
        }

        const method = msg.method.trim().toLowerCase();
        if (!TOOL_CALL_METHODS.has(method)) {
            if (TOOL_LIST_METHODS.has(method) && id !== null) this.responses.trackToolList(id);
            this.forward(msg);
            return;
        }

        const respondTo = has("id") ? id : undefined;
        try {
            await this.handleToolCall(msg, respondTo);
        } catch (err) {
            this.failClosed(respondTo, err);
        }
    }

    /** respondTo is undefined for notifications (no response may be sent). */
    private async handleToolCall(msg: Record<string, unknown>, respondTo: JsonRpcId | undefined): Promise<void> {
        const call = this.parseToolCall(msg.params);
        if (call === null) {
            Logger.info("Rejected malformed tools/call");
            this.writeError(respondTo, INVALID_PARAMS, "[AgentBrake] BLOCK: malformed tools/call params");
            return;
        }

        // A result that cannot be matched to its call would escape the policies, so calls that
        // would produce one are refused.
        if (respondTo === null) {
            this.writeError(null, INVALID_REQUEST, "[AgentBrake] BLOCK: request id must be a string or number");
            return;
        }
        if (respondTo !== undefined && this.responses.isInFlight(respondTo)) {
            this.writeError(respondTo, INVALID_REQUEST, "[AgentBrake] BLOCK: request id is already in flight");
            return;
        }
        if (call.isTask) {
            this.writeError(respondTo, INVALID_PARAMS, "[AgentBrake] BLOCK: task-augmented calls are not supported");
            return;
        }

        const decision = await this.engine.decide(toolCallRequest(call.name, call.args), this.monitor.getState());
        if (this.terminating) return; // the session ended while the policies were deciding
        if (!decision.allowed) {
            this.refuse(respondTo, call.name, decision.trace, decision.verdict, decision.error);
            return;
        }

        for (const warning of decision.warnings) {
            this.monitor.logAction("WARN");
            Logger.violation(warning.policyName, warning.reason, {
                action: "WARN",
                tool: call.name,
                stats: this.monitor.getStats()
            });
        }

        // Only calls that were actually allowed count toward max_tool_calls.
        this.monitor.incrementToolCalls();
        if (respondTo !== undefined) this.responses.trackCall(respondTo, call.name, call.args);
        this.forward(msg);
    }

    /** Returns the call if params is a well-formed tools/call payload, else null. */
    private parseToolCall(params: unknown): { name: string; args: Record<string, unknown>; isTask: boolean } | null {
        if (params === null || typeof params !== "object" || Array.isArray(params)) return null;
        const p = params as Record<string, unknown>;
        if (typeof p.name !== "string" || p.name.length === 0) return null;
        const isTask = p.task !== undefined;
        if (p.arguments === undefined) return { name: p.name, args: {}, isTask };
        if (p.arguments === null || typeof p.arguments !== "object" || Array.isArray(p.arguments)) return null;
        return { name: p.name, args: p.arguments as Record<string, unknown>, isTask };
    }

    /** Forward exactly what was parsed (re-serialised), so the server sees what the policies saw. */
    private forward(message: Record<string, unknown>): void {
        const keepsUp = this.child?.stdin?.write(JSON.stringify(message) + "\n") ?? true;
        if (!keepsUp) this.serverBusy = true;
    }

    /** Record, log and answer a refused call. */
    private refuse(respondTo: JsonRpcId | undefined, toolName: string, trace: TraceEntry[], verdict: Verdict, err?: unknown): void {
        if (verdict.action === "request_approval") {
            this.monitor.logAction("APPROVAL_REQUIRED");
            Logger.logEvent("APPROVAL_REQUIRED", {
                policy: verdict.policyName,
                tool: toolName,
                reason: verdict.reason,
                trace
            });
            this.writeError(respondTo, APPROVAL_ERROR,
                `[AgentBrake] APPROVAL_REQUIRED: ${verdict.reason}`,
                { policy: verdict.policyName, action: "request_approval", status: "pending" });
            return;
        }

        this.monitor.setBlocked(verdict.reason);
        this.monitor.logAction(verdict.action);
        Logger.violation(verdict.policyName, verdict.reason, {
            action: verdict.action.toUpperCase(),
            tool: toolName,
            stats: this.monitor.getStats(),
            trace,
            ...(err !== undefined ? { error: err instanceof Error ? err.message : String(err) } : {})
        });

        if (verdict.action === "kill") this.killSession(respondTo, verdict);
        else this.writePolicyError(respondTo, verdict);
    }

    // ---- termination --------------------------------------------------------------------

    /** Stop the server, answer the triggering call (if any) and exit non-zero. */
    private killSession(respondTo: JsonRpcId | undefined, verdict: Verdict): void {
        if (this.terminating) return;
        Logger.info("KILL action triggered. Exiting proxy.", { policy: verdict.policyName });
        this.terminate(1, replied => this.writePolicyError(respondTo, verdict, replied));
    }

    /**
     * The server is stopped first, then the reply is written: a client that is not reading must
     * not delay the kill. Exits once both are done, or after a short grace period.
     */
    private terminate(code: number, reply: (replied: () => void) => void): void {
        if (this.terminating) return;
        this.terminating = true;
        if (this.deadlineTimer) clearTimeout(this.deadlineTimer);

        const child = this.child;
        let done = false;
        const finish = () => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            // A server that ignores SIGTERM must not outlive the session.
            if (child && child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
            this.exit(code);
        };
        const timer = setTimeout(finish, KILL_GRACE_MS);
        const closed = new Promise<void>(resolve => {
            if (child) child.once("close", () => resolve());
            else resolve();
        });
        child?.kill();
        void Promise.all([closed, new Promise<void>(resolve => reply(resolve))]).then(finish);
    }

    /** Hard timer for policies with a deadline (max runtime), so it fires without a tool call. */
    private armDeadline(): void {
        const deadline = this.engine.deadline();
        if (deadline === null) return;
        const delay = Math.max(0, deadline.at - this.now());
        if (delay > MAX_TIMER_MS) return; // left to the per-call check

        const { policyName } = deadline;
        this.deadlineTimer = setTimeout(() => {
            this.monitor.logAction("KILL");
            Logger.violation(policyName, "Session deadline reached", {
                action: "KILL",
                stats: this.monitor.getStats()
            });
            this.killSession(undefined, { policyName, action: "kill", reason: "Session deadline reached." });
        }, delay);
        this.deadlineTimer.unref?.();
    }

    // ---- server -> client ---------------------------------------------------------------

    private handleServerEvent(event: FrameEvent): void {
        if (event.type === "invalid") {
            // Cannot be forwarded as a valid message; dropping is the only safe option.
            Logger.info("Dropped invalid server message", { reason: event.reason });
            return;
        }

        const line = event.line;
        if (!line.trim()) return;

        let parsed: unknown;
        try {
            parsed = JSON.parse(line);
        } catch {
            Logger.info("Dropped non-JSON output from target server", { length: line.length });
            return;
        }

        const replacement = this.responses.process(parsed);
        this.writeLine(replacement === null ? line : JSON.stringify(replacement));
    }

    // ---- output -------------------------------------------------------------------------

    private writeLine(line: string, callback?: () => void): void {
        if (!this.output.write(line + "\n", callback)) this.child?.stdout?.pause();
    }

    private writeError(id: JsonRpcId | undefined, code: number, message: string, data?: Record<string, unknown>, callback?: () => void): void {
        if (id === undefined) {
            // Notification: JSON-RPC forbids a response.
            callback?.();
            return;
        }
        this.writeLine(JSON.stringify({
            jsonrpc: "2.0",
            id,
            error: { code, message, ...(data ? { data } : {}) }
        }), callback);
    }

    private writePolicyError(id: JsonRpcId | undefined, verdict: Verdict, callback?: () => void): void {
        this.writeError(id, POLICY_ERROR,
            `[AgentBrake] ${verdict.action.toUpperCase()}: ${verdict.reason}`,
            { policy: verdict.policyName, action: verdict.action },
            callback);
    }
}
