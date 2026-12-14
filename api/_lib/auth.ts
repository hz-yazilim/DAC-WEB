import { getAuthenticatedUser, supabaseRequest } from "./supabase";

export async function requireUser(req: any) {
  const user = await getAuthenticatedUser(req.headers.authorization);
  return user?.id ? user : null;
}
export async function hashApiKey(key: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key));
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
export function createApiKeySecret() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const secret = Array.from(bytes).map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return `dac_live_${secret}`;
}
export async function requireApiKey(req: any) {
  const authorization = req.headers.authorization;
  if (typeof authorization !== "string" || !authorization.startsWith("Bearer dac_live_")) return null;
  const secret = authorization.slice(7).trim();
  const rows = await supabaseRequest(`/rest/v1/api_keys?key_hash=eq.${await hashApiKey(secret)}&revoked_at=is.null&select=id,user_id`);
  const row = Array.isArray(rows) ? rows[0] : null;
  return row?.id && row?.user_id ? row : null;
}
