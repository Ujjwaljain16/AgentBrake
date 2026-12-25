import { spawn, ChildProcess } from "child_process";
import * as path from "path";
import * as readline from "readline";

/** What AgentBrake did with a call. "NO_ANSWER" is a failure of the demo, never a refusal. */
export type Outcome = "ALLOW" | "BLOCK" | "KILL" | "REQUEST_APPROVAL" | "NO_ANSWER";

const REPLY_TIMEOUT_MS = 15_000;

/** A minimal MCP client that runs the mock tool server behind AgentBrake. */
export class DemoClient {
    private child: ChildProcess | null = null;
    private nextId = 1;
    private waiting = new Map<number, (reply: any) => void>();

    /** Starts the proxy and waits until the tool server behind it answers. Restarts it if it was killed. */
    async connect(): Promise<void> {
        const child = spawn(process.execPath, [
            path.resolve(__dirname, "../src/proxy/index.js"),
            process.execPath,
            path.resolve(__dirname, "enterprise-tools.js")
        ], {
            stdio: ["pipe", "pipe", "ignore"],
            env: { ...process.env, AGENT_BRAKE_CONFIG: path.resolve(__dirname, "../../examples/enterprise-config.yml") }
        });
        this.child = child;
        child.stdin!.on("error", () => undefined); // reported through the unanswered request
        readline.createInterface({ input: child.stdout! }).on("line", line => {
            const reply = JSON.parse(line);
            this.waiting.get(reply.id)?.(reply);
        });
        child.on("close", () => {
            if (this.child === child) this.child = null;
            for (const settle of this.waiting.values()) settle(null);
        });

        const hello = await this.request("initialize", {
            protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "demo", version: "1.0.0" }
        });
        if (!hello?.result) throw new Error("The tool server did not start behind AgentBrake.");
    }

    async callTool(name: string, args: Record<string, unknown>): Promise<Outcome> {
        if (!this.child) await this.connect();
        const reply = await this.request("tools/call", { name, arguments: args });
        if (!reply) return "NO_ANSWER";
        if (!reply.error) return "ALLOW";
        const action = String(reply.error.data?.action ?? "").toUpperCase();
        if (action === "KILL") await this.closed();
        return action === "KILL" || action === "REQUEST_APPROVAL" ? action : "BLOCK";
    }

    async stop(): Promise<void> {
        this.child?.stdin?.end();
        await this.closed();
    }

    private closed(): Promise<void> {
        const child = this.child;
        if (!child || child.exitCode !== null) return Promise.resolve();
        return new Promise(resolve => child.once("close", () => resolve()));
    }

    private request(method: string, params: unknown): Promise<any> {
        const id = this.nextId++;
        return new Promise(resolve => {
            const settle = (reply: any) => {
                clearTimeout(timer);
                this.waiting.delete(id);
                resolve(reply);
            };
            const timer = setTimeout(() => settle(null), REPLY_TIMEOUT_MS);
            this.waiting.set(id, settle);
            this.child!.stdin!.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
        });
    }
}
