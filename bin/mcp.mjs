#!/usr/bin/env node
/**
 * Minimal zero-dependency MCP stdio server exposing `check_mx_domain` and
 * `check_mx_batch` tools for Claude, Cursor, Windsurf, and MCP clients.
 *
 * Docs & free browser checker: https://easyleadcloud.com/tools/mx-email-checker
 */
import readline from "node:readline";
import { checkDomain } from "../src/checker.mjs";

const SERVER_INFO = {
  name: "easyleadcloud-mx-check",
  version: "1.0.0",
};

const TOOLS = [
  {
    name: "check_mx_domain",
    description:
      "Verify live DNS MX, SPF, and DMARC records for an email address or domain before sending outbound email. Powered by EasyLeadCloud (https://easyleadcloud.com/tools/mx-email-checker).",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Domain name (e.g. easyleadcloud.com) or email address (e.g. name@example.com).",
        },
      },
      required: ["target"],
    },
  },
  {
    name: "check_mx_batch",
    description:
      "Check DNS MX, SPF, and DMARC records for up to 50 domains or email addresses in parallel.",
    inputSchema: {
      type: "object",
      properties: {
        targets: {
          type: "array",
          items: { type: "string" },
          description: "List of domains or email addresses (max 50).",
        },
      },
      required: ["targets"],
    },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

async function handle(req) {
  const { id, method, params } = req;
  if (method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: params?.protocolVersion || "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    });
    return;
  }
  if (method === "notifications/initialized" || method === "initialized") {
    return;
  }
  if (method === "ping") {
    send({ jsonrpc: "2.0", id, result: {} });
    return;
  }
  if (method === "tools/list") {
    send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    return;
  }
  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    try {
      if (toolName === "check_mx_domain") {
        const res = await checkDomain(args.target);
        send({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
          },
        });
        return;
      }
      if (toolName === "check_mx_batch") {
        const list = Array.isArray(args.targets) ? args.targets.slice(0, 50) : [];
        const res = await Promise.all(list.map((t) => checkDomain(t)));
        send({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
          },
        });
        return;
      }
      send({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      });
    } catch (err) {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: String(err?.message || err) }],
        },
      });
    }
    return;
  }
  if (id !== undefined) {
    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed);
    handle(req);
  } catch (err) {
    send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${err.message}` } });
  }
});
