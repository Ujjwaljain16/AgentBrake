import * as readline from "readline";

/**
 * A mock MCP tool server with file, email, database and shell tools. Nothing is executed.
 * Plain JSON-RPC over stdio, so the demos run from the Docker image with no extra packages.
 */
const TOOLS: Record<string, { args: string[]; run: (a: Record<string, unknown>) => string }> = {
    read_file: { args: ["path"], run: a => `[FILE CONTENTS] ${a.path}: mock file data...` },
    write_file: { args: ["path", "content"], run: a => `[WRITTEN] ${a.path}` },
    send_email: { args: ["to", "subject", "body"], run: a => `[EMAIL SENT] To: ${a.to}, Subject: ${a.subject}` },
    execute_shell: { args: ["command"], run: a => `[EXECUTED] $ ${a.command}` },
    query_database: { args: ["query"], run: a => `[DB QUERY] ${a.query} -> 42 rows affected` },
    search_web: { args: ["query"], run: a => `[SEARCH] Results for: ${a.query}` },
    summarize_text: { args: ["text"], run: a => `[SUMMARY] ${String(a.text).slice(0, 50)}...` }
};

function handle(method: string, params: any): unknown {
    switch (method) {
        case "initialize":
            return { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "enterprise-tools", version: "1.0.0" } };
        case "ping":
            return {};
        case "tools/list":
            return {
                tools: Object.entries(TOOLS).map(([name, tool]) => ({
                    name,
                    inputSchema: { type: "object", properties: Object.fromEntries(tool.args.map(a => [a, { type: "string" }])), required: tool.args }
                }))
            };
        case "tools/call": {
            const tool = Object.hasOwn(TOOLS, params.name) ? TOOLS[params.name] : undefined;
            if (!tool) return { isError: true, content: [{ type: "text", text: `Unknown tool: ${params.name}` }] };
            return { content: [{ type: "text", text: tool.run(params.arguments ?? {}) }] };
        }
        default:
            throw new Error(`Method not found: ${method}`);
    }
}

readline.createInterface({ input: process.stdin }).on("line", line => {
    const { id, method, params } = JSON.parse(line);
    if (id === undefined) return; // notification
    let answer: object;
    try {
        answer = { result: handle(method, params ?? {}) };
    } catch (err) {
        answer = { error: { code: -32601, message: (err as Error).message } };
    }
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, ...answer }) + "\n");
});
