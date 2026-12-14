const baseUrl = () => process.env.SUPABASE_URL?.replace(/\/$/, "");
const anonKey = () => process.env.SUPABASE_PUBLISHABLE_KEY || process.env.SUPABASE_ANON_KEY;
const serviceKey = () => process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY;

export function hasSupabaseConfig() {
  return Boolean(baseUrl() && anonKey() && serviceKey());
}
export function requireSupabaseConfig() {
  if (!hasSupabaseConfig()) throw new Error("SUPABASE_NOT_CONFIGURED");
}
export async function supabaseRequest(path: string, options: RequestInit = {}, privileged = true) {
  requireSupabaseConfig();
  const key = privileged ? serviceKey()! : anonKey()!;
  const headers = new Headers(options.headers || {});
  headers.set("apikey", key);
  if (key.startsWith("sb_secret_")) headers.delete("Authorization");
  else headers.set("Authorization", `Bearer ${key}`);
  headers.set("Content-Type", "application/json");
  const response = await fetch(`${baseUrl()}${path}`, { ...options, headers });
  const raw = await response.text();
  let data: any = null;
  try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
  if (!response.ok) {
    const error: any = new Error(data?.message || data?.hint || "Supabase isteği başarısız.");
    error.status = response.status;
    error.details = data;
    throw error;
  }
  return data;
}
export async function getAuthenticatedUser(authorization: string | undefined) {
  if (!authorization?.startsWith("Bearer ")) return null;
  requireSupabaseConfig();
  const response = await fetch(`${baseUrl()}/auth/v1/user`, {
    headers: { apikey: anonKey()!, Authorization: authorization }
  });
  if (!response.ok) return null;
  return response.json();
}
