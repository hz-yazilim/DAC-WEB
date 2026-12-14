export function setCors(res: any) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-Id");
  res.setHeader("Access-Control-Max-Age", "86400");
}
export function json(res: any, status: number, data: unknown) {
  res.status(status).setHeader("Content-Type", "application/json; charset=utf-8").json(data);
}
export function methodNotAllowed(res: any, allow: string[]) {
  res.setHeader("Allow", allow.join(", "));
  return json(res, 405, { success: false, error: { code: "METHOD_NOT_ALLOWED", message: "Bu HTTP yöntemi desteklenmiyor." } });
}
export function parseBody(req: any): any {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") return JSON.parse(req.body);
  return {};
}
export function handleOptions(req: any, res: any): boolean {
  setCors(res);
  if (req.method === "OPTIONS") { res.status(204).end(); return true; }
  return false;
}
