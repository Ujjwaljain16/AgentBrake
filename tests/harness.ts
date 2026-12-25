import { PassThrough } from "stream";
import { startMemoryProxy } from "../bench/memoryProxy";
import { BrakeProxy, BrakeProxyOptions } from "../src/proxy/interceptor";
import { Policy } from "../src/policy/types";

export const settle = (ms = 5) => new Promise(resolve => setTimeout(resolve, ms));

export interface Harness {
    proxy: BrakeProxy;
    input: PassThrough;
    child: any;
    toServer: string[];
    toClient: string[];
    exit: jest.Mock;
    sendToClientRaw: (data: string | Buffer) => void;
    /** Write one JSON-RPC line from the fake server. */
    serverSays: (message: unknown) => void;
}

/** A BrakeProxy wired to in-memory streams and a fake child process. */
export function createHarness(policies: Policy[], options: BrakeProxyOptions = {}): Harness {
    const toServer: string[] = [];
    const toClient: string[] = [];
    const exit = jest.fn();
    const { proxy, input, child } = startMemoryProxy(
        policies,
        line => toServer.push(line),
        line => toClient.push(line),
        { ...options, exit }
    );
    jest.spyOn(child, "kill");

    return {
        proxy,
        input,
        child,
        toServer,
        toClient,
        exit,
        sendToClientRaw: d => input.write(d),
        serverSays: message => child.stdout.write(JSON.stringify(message) + "\n")
    };
}

export const call = (id: number, name: string, args: unknown = {}) =>
    JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
