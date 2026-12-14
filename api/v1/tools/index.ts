import { tools } from "../../_lib/catalog";
import { handleOptions, json, methodNotAllowed } from "../../_lib/http";

export default function handler(req: any, res: any) {
  if (handleOptions(req, res)) return;
  if (req.method !== "GET") return methodNotAllowed(res, ["GET", "OPTIONS"]);
  const mcpTools = tools.map((tool) => ({ name: tool.name, description: tool.description, inputSchema: tool.inputSchema }));
  return json(res, 200, { success: true, tools: mcpTools, count: mcpTools.length, protocol: "dacweb-tools-v1" });
}
