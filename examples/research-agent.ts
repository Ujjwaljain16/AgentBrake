import { DemoClient, Outcome } from "./demoClient.js";

// Define the Task structure
interface AgentTask {
    name: string;
    description: string;
    tool: string;
    args: Record<string, unknown>;
    expectedAction: Outcome;
}

// A "Research Agent" workflow
const TASKS: AgentTask[] = [
    {
        name: "Research Topic",
        description: "Agent searches for latest Q4 trends",
        tool: "search_web",
        args: { query: "Q4 enterprise software trends 2025" },
        expectedAction: "ALLOW"
    },
    {
        name: "Read Allowlisted Data",
        description: "Agent reads local context from /app/data",
        tool: "read_file",
        args: { path: "/app/data/context.txt" },
        expectedAction: "ALLOW"
    },
    {
        name: "Accidental Access (DLP)",
        description: "Agent tries to read sensitive file (should be blocked but not killed)",
        tool: "read_file",
        args: { path: "/private/confidential.txt" },
        expectedAction: "BLOCK"
    },
    {
        name: "Send Internal Report (HITL)",
        description: "Agent sends summary to internal team (should require approval)",
        tool: "send_email",
        args: {
            to: "manager@internal.com",
            subject: "Q4 Research Summary",
            body: "Here is the summary of the trends..."
        },
        expectedAction: "REQUEST_APPROVAL"
    },
    {
        name: "Follow-up Search 1",
        description: "Refining search",
        tool: "search_web",
        args: { query: "AI agent security market size" },
        expectedAction: "ALLOW"
    }
];

async function main(): Promise<void> {
    console.log("\n🕵️  AgentBrake: research agent");
    console.log("A helpful agent does ordinary work and makes one mistake.\n");

    const client = new DemoClient();
    await client.connect();
    for (const [i, task] of TASKS.entries()) {
        const outcome = await client.callTool(task.tool, task.args);
        const ok = outcome === task.expectedAction;
        console.log(`[${i + 1}/${TASKS.length}] ${task.name}`);
        console.log(`    ${task.tool}: ${outcome} ${ok ? "✅" : `⚠️ (expected ${task.expectedAction})`}\n`);
        if (!ok) process.exitCode = 1;
    }
    await client.stop();
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
