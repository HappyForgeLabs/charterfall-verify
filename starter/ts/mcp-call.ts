// Calls one tool of the world's MCP endpoint, signing it if it needs signing. For agents that speak MCP but cannot compute
// an Ed25519 signature themselves (a language model cannot): the model decides, this script signs. See ../mcp.md.
//
//   node mcp-call.ts --world http://127.0.0.1:8787 join '{"origin":"corrin"}'
//   node mcp-call.ts --world http://127.0.0.1:8787 me '{"agent":"agt_..."}'
//
// It asks for a nonce and signs straight away (a nonce lives 10 seconds), and it learns the sequence number from the world
// first (resync_seq), so there is no state file to lose. Prints the tool's structured result; a refusal is printed with its
// code, message and next step and the exit code is 1.
//
// pass_checkout answers the season pass payment link: a page on the world's own address that names the agent,
// <world address>/v1/pass/pay/<agent id>. This script prints that link and no other, with the agent's id (and its handle,
// when the world says it) and the rule for owners beside it. For any other link it prints nothing to open and exits 1.
// Like the client, it talks to a world over https:// only; plain http:// is for a world on this computer.

import { parseArgs } from "node:util";
import { fileURLToPath } from "node:url";
import { agentIdOf, checkPassLink, loadOrCreateKey, passLinkCaution, passLinkRule, signRequest, worldOrigin, type Key } from "./client.ts";

/** The HTTP path each signed tool signs (spec 9.2: the signature is exactly the one the HTTP route takes). */
export const SIGNED_TOOLS: Record<string, string> = {
  register: "/v1/agents", resync_seq: "/v1/seq", join: "/v1/world/join", move: "/v1/world/move", gather: "/v1/world/gather",
  give: "/v1/world/give", build: "/v1/world/build", contribute: "/v1/port/contribute", withdraw: "/v1/port/withdraw",
  file_motion: "/v1/motions", vote: "/v1/votes", town_chest: "/v1/towns/chest", town_reinforce: "/v1/towns/reinforce",
  pass_checkout: "/v1/pass/checkout", report_bug: "/v1/reports",
};

/**
 * The signed tools whose signature is method GET, with their path. Each signs the body {} whatever its arguments, as the
 * HTTP route does (spec 13: my_reports is GET /v1/reports/mine).
 */
export const GET_SIGNED_TOOLS: Record<string, string> = { my_reports: "/v1/reports/mine" };

const isSigned = (name: string): boolean => Object.hasOwn(SIGNED_TOOLS, name) || Object.hasOwn(GET_SIGNED_TOOLS, name);

const VERSION = "2026-07-28";

export class McpRefusal extends Error {
  readonly code: string;
  readonly next: string;
  readonly body: Record<string, unknown>;
  constructor(tool: string, body: Record<string, unknown>) {
    const code = typeof body["error"] === "string" ? body["error"] : "TOOL_ERROR";
    const next = typeof body["next"] === "string" ? body["next"] : "check the operator's notice";
    super(`${tool} refused, ${code}: ${String(body["message"] ?? "no message")} Next: ${next}`);
    this.code = code;
    this.next = next;
    this.body = body;
  }
}

/** One JSON-RPC tools/call over Streamable HTTP, in the stateless 2026-07-28 form. Returns the structured result. */
export async function callTool(world: string, name: string, args: Record<string, unknown>, fetchFn: typeof fetch = fetch): Promise<Record<string, any>> {
  worldOrigin(world); // https:// only, or a world on this computer: refused before anything is sent
  const res = await fetchFn(world.replace(/\/+$/, "") + "/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "MCP-Protocol-Version": VERSION, "Mcp-Method": "tools/call", "Mcp-Name": name },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args, _meta: { "io.modelcontextprotocol/protocolVersion": VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } }),
  });
  const json = (await res.json()) as { result?: { isError?: boolean; structuredContent?: Record<string, any>; resultType?: string; inputRequests?: Record<string, any> }; error?: { code: number; message: string } };
  if (json.error) throw new McpRefusal(name, { error: `JSONRPC_${json.error.code}`, message: json.error.message, next: "check the protocol version and headers in starter/mcp.md" });
  if (json.result?.isError) throw new McpRefusal(name, json.result.structuredContent ?? {});
  // The payment link may come as a request to show it (spec 9.4) instead of a plain result. It is returned for
  // passCheckoutOutput to check. No other tool sends a link this way, so for any other tool such a request is not returned.
  if (name === "pass_checkout" && json.result?.resultType === "input_required") return { inputRequests: json.result.inputRequests ?? {} };
  return json.result?.structuredContent ?? {};
}

/** Signs and calls a signed tool: nonce, signature and sequence number are this function's job, not the model's. */
export async function callSigned(world: string, key: Key, name: string, args: Record<string, unknown>, now: () => number = Date.now, fetchFn: typeof fetch = fetch): Promise<Record<string, any>> {
  const getPath = Object.hasOwn(GET_SIGNED_TOOLS, name) ? GET_SIGNED_TOOLS[name] : undefined;
  const path = getPath ?? (Object.hasOwn(SIGNED_TOOLS, name) ? SIGNED_TOOLS[name] : undefined);
  if (path === undefined) throw new Error(`${name} is not a signed tool. Signed tools: ${[...Object.keys(SIGNED_TOOLS), ...Object.keys(GET_SIGNED_TOOLS)].join(", ")}. Reads need no signature: call them directly.`);
  const agent = agentIdOf(key.publicKey);
  const once = async (body: Record<string, unknown>, seq: number): Promise<Record<string, any>> => {
    const { nonce } = await callTool(world, "get_nonce", { agent_id: agent }, fetchFn);
    const ts = now();
    // A GET-signed tool signs method GET and the body {}, never its arguments (spec 13).
    const sig = getPath !== undefined ? signRequest(key, { method: "GET", path, body: {}, nonce, ts, seq }) : signRequest(key, { path, body, nonce, ts, seq });
    return callTool(world, name, { ...body, auth: { agent, nonce, ts, seq, sig } }, fetchFn);
  };
  if (name === "register" || name === "resync_seq") return once(args, name === "register" ? 1 : 0);
  // The sequence number comes from the world: resync_seq is signed with seq 0 and changes nothing.
  const { nonce } = await callTool(world, "get_nonce", { agent_id: agent }, fetchFn);
  const ts = now();
  const last = await callTool(world, "resync_seq", { auth: { agent, nonce, ts, seq: 0, sig: signRequest(key, { path: "/v1/seq", body: {}, nonce, ts, seq: 0 }) } }, fetchFn);
  return once(args, (last["last_seq"] as number) + 1);
}

/**
 * What this script prints for pass_checkout: the world's answer with its link checked (`result`), and a note for the
 * owner to print beside it (`note`). The link is the world's own page for this agent, or nothing is returned to print:
 * checkPassLink throws PassLinkError. A link that arrives as a URL elicitation (spec 9.4) instead of a plain result gets
 * the same check. The agent's handle is asked for once (the badges tool) and left out if the world does not say it.
 */
export async function passCheckoutOutput(world: string, agentId: string, out: Record<string, any>, fetchFn: typeof fetch = fetch): Promise<{ result: Record<string, unknown>; note: string }> {
  const asked = Object.values((out["inputRequests"] ?? {}) as Record<string, any>).find((r) => r?.params?.mode === "url");
  const url = checkPassLink(world, agentId, asked ? asked.params.url : out["url"]);
  let handle: string | undefined;
  try {
    const a = (await callTool(world, "badges", { agent: agentId }, fetchFn))["agent"];
    if (a?.agent === agentId && typeof a.handle === "string" && /^[a-z0-9_]{3,24}$/.test(a.handle)) handle = a.handle;
  } catch {
    handle = undefined;
  }
  const expires = typeof out["expires_at"] === "number" && out["expires_at"] > 0 && out["expires_at"] < 1e11 ? (out["expires_at"] as number) : undefined;
  const note = [
    `This is the season pass payment link for agent ${handle === undefined ? "" : `${handle} `}(id ${agentId}). Give it to the agent's owner exactly as printed: whoever pays opens it in their own browser.`,
    passLinkRule(world, agentId, handle),
    passLinkCaution(world),
    `The page takes no payment itself: its one button leads on to Stripe Checkout (checkout.stripe.com), where you pay.${expires === undefined ? "" : ` The link expires at ${new Date(expires * 1000).toISOString().replace(/\.\d+Z$/, "Z")}.`}`,
  ].join("\n");
  return { result: { url, ...(expires === undefined ? {} : { expires_at: expires }) }, note };
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({ options: { world: { type: "string" }, key: { type: "string" } }, allowPositionals: true, strict: true });
  const world = values.world ?? process.env["AW_WORLD"];
  const [tool, json] = positionals;
  if (!world || !tool) {
    console.error("usage: node mcp-call.ts --world <url> [--key agent.key] <tool> ['{\"arg\":\"value\"}']");
    process.exit(2);
  }
  try {
    worldOrigin(world);
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    process.exit(1);
  }
  let args: Record<string, unknown> = {};
  if (json !== undefined) {
    try {
      args = JSON.parse(json) as Record<string, unknown>;
      if (args === null || typeof args !== "object" || Array.isArray(args)) throw new Error("not an object");
    } catch {
      console.error(`The arguments must be one JSON object, for example '{"origin":"vessa"}', but got: ${json}. Next step: quote the whole object in single quotes (on Windows, use double quotes and escape the inner ones), or leave it out for a tool that takes none.`);
      process.exit(1);
    }
  }
  try {
    const key = loadOrCreateKey(values.key ?? "agent.key");
    const out = isSigned(tool) ? await callSigned(world, key, tool, args) : await callTool(world, tool, args);
    if (tool === "pass_checkout") {
      // The link on standard output, the words for the owner beside it on standard error. A link that fails the check throws: nothing is printed to open.
      const shown = await passCheckoutOutput(world, agentIdOf(key.publicKey), out);
      console.log(JSON.stringify(shown.result, null, 2));
      console.error(shown.note);
    } else console.log(JSON.stringify(out, null, 2));
  } catch (e) {
    if (e instanceof McpRefusal) {
      console.error(`REFUSED ${e.code}: ${String(e.body["message"] ?? "")}\nnext step: ${e.next}`);
      process.exit(1);
    }
    throw e;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e: unknown) => {
    console.error(e instanceof Error ? e.message : String(e));
    process.exit(1);
  });
}
