import { ChildProcess } from "child_process";
import { EventEmitter } from "events";
import { PassThrough } from "stream";
import { BrakeProxy, BrakeProxyOptions } from "../src/proxy/interceptor.js";
import { Policy } from "../src/policy/types.js";

function eachLine(stream: PassThrough, handle: (line: string) => void): void {
    let rest = "";
    stream.on("data", (chunk: Buffer) => {
        const lines = (rest + chunk.toString()).split("\n");
        rest = lines.pop() as string;
        lines.forEach(handle);
    });
}

export interface MemoryProxy {
    proxy: BrakeProxy;
    /** What the client writes. */
    input: PassThrough;
    /** What the client reads. */
    output: PassThrough;
    /** Stand-in for the server process. Its kill() closes it, like a well-behaved server. */
    child: ChildProcess & { stdin: PassThrough; stdout: PassThrough };
}

/** A real BrakeProxy between in-memory streams, with callbacks standing in for client and server. */
export function startMemoryProxy(
    policies: Policy[],
    onServerLine: (line: string, reply: (message: unknown) => void) => void,
    onClientLine: (line: string) => void,
    options: BrakeProxyOptions = {}
): MemoryProxy {
    const input = new PassThrough();
    const output = new PassThrough();
    const child = Object.assign(new EventEmitter(), {
        stdin: new PassThrough(),
        stdout: new PassThrough(),
        exitCode: null,
        signalCode: null as string | null,
        kill(signal: string = "SIGTERM") {
            child.signalCode = signal;
            setImmediate(() => child.emit("close", null, signal));
            return true;
        }
    });
    eachLine(child.stdin, line => onServerLine(line, message => child.stdout.write(JSON.stringify(message) + "\n")));
    eachLine(output, onClientLine);

    const proxy = new BrakeProxy("mock", [], policies, {
        exit: () => undefined,
        ...options,
        input,
        output,
        spawnFn: () => child as unknown as ChildProcess
    });
    proxy.start();
    return { proxy, input, output, child: child as unknown as MemoryProxy["child"] };
}
