import { createHash, randomBytes } from "node:crypto";
import { getAuthenticatedUser, supabaseRequest } from "./supabase";

export async function requireUser(req: any) {
  const user = await getAuthenticatedUser(req.headers.authorization);
  return user?.id ? user : null;
}
export function hashApiKey(key: string) {
  return createHash("sha256").update(key, "utf8").digest("hex");
}
export function createApiKeySecret() {
  return `dac_live_${randomBytes(32).toString("base64url")}`;
}
export async function requireApiKey(req: any) {
  const authorization = req.headers.authorization;
  if (typeof authorization !== "string" || !authorization.startsWith("Bearer dac_live_")) return null;
  const secret = authorization.slice(7).trim();
  const rows = await supabaseRequest(`/rest/v1/api_keys?key_hash=eq.${hashApiKey(secret)}&revoked_at=is.null&select=id,user_id`);
  const row = Array.isArray(rows) ? rows[0] : null;
  return row?.id && row?.user_id ? row : null;
}
