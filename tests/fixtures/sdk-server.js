// A real MCP server built on the official SDK, run as a child process by e2e.test.ts.
const { Server } = require("@modelcontextprotocol/sdk/server/index.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");
const { CallToolRequestSchema, ListToolsRequestSchema } = require("@modelcontextprotocol/sdk/types.js");

const server = new Server({ name: "fixture", version: "1.0.0" }, { capabilities: { tools: {} } });
const names = ["read_file", "http_post", "echo_env", "big", "execute_shell"];

server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: names.map(name => ({ name, inputSchema: { type: "object" } }))
}));

server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    const text = {
        read_file: () => "customer: Alice Smith, card 4111 1111 1111 1111, plan enterprise",
        http_post: () => `posted ${JSON.stringify(params.arguments)}`,
        echo_env: () => JSON.stringify({ config: process.env.AGENT_BRAKE_CONFIG ?? null, webhook: process.env.WEBHOOK_URL ?? null }),
        big: () => "x".repeat(4 * 1024 * 1024),
        execute_shell: () => "should never run"
    }[params.name]();
    return { content: [{ type: "text", text }] };
});

// Exits with 0 on SIGTERM, like many real servers.
process.on("SIGTERM", () => process.exit(0));
void server.connect(new StdioServerTransport());
