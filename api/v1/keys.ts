import { createApiKeySecret, hashApiKey, requireUser } from "../_lib/auth";
import { handleOptions, json, methodNotAllowed, parseBody } from "../_lib/http";
import { supabaseRequest } from "../_lib/supabase";

export default async function handler(req: any, res: any) {
  if (handleOptions(req, res)) return;
  try {
    const user = await requireUser(req);
    if (!user) return json(res, 401, { success: false, error: { code: "UNAUTHENTICATED", message: "Bu işlem için giriş yapmalısınız." } });
    if (req.method === "GET") {
      const rows = await supabaseRequest(`/rest/v1/api_keys?user_id=eq.${user.id}&select=id,name,key_prefix,created_at,last_used_at,revoked_at&order=created_at.desc`);
      return json(res, 200, { success: true, keys: rows });
    }
    if (req.method === "POST") {
      const body = parseBody(req);
      const name = typeof body.name === "string" ? (body.name.trim().slice(0, 60) || "Yeni API anahtarı") : "Yeni API anahtarı";
      const active = await supabaseRequest(`/rest/v1/api_keys?user_id=eq.${user.id}&revoked_at=is.null&select=id`);
      if (Array.isArray(active) && active.length >= 10) return json(res, 409, { success: false, error: { code: "KEY_LIMIT_REACHED", message: "En fazla 10 aktif API anahtarı oluşturabilirsiniz." } });
      const secret = createApiKeySecret();
      const rows = await supabaseRequest("/rest/v1/api_keys", { method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify([{ user_id: user.id, name, key_prefix: secret.slice(0, 18), key_hash: await hashApiKey(secret) }]) });
      const created = Array.isArray(rows) ? rows[0] : rows;
      return json(res, 201, { success: true, key: secret, metadata: { id: created.id, name: created.name, key_prefix: created.key_prefix, created_at: created.created_at }, warning: "Bu anahtar yalnızca şimdi gösterilir. Güvenli bir yerde saklayın." });
    }
    if (req.method === "DELETE") {
      const id = String(req.query?.id || "");
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json(res, 400, { success: false, error: { code: "INVALID_KEY_ID", message: "Geçerli bir anahtar kimliği gerekli." } });
      await supabaseRequest(`/rest/v1/api_keys?id=eq.${id}&user_id=eq.${user.id}&revoked_at=is.null`, { method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ revoked_at: new Date().toISOString() }) });
      return json(res, 200, { success: true });
    }
    return methodNotAllowed(res, ["GET", "POST", "DELETE", "OPTIONS"]);
  } catch (error: any) {
    if (error.message === "SUPABASE_NOT_CONFIGURED") return json(res, 503, { success: false, error: { code: "BACKEND_NOT_CONFIGURED", message: "Supabase bağlantısı henüz yapılandırılmadı." } });
    return json(res, 500, { success: false, error: { code: "INTERNAL_ERROR", message: "İşlem tamamlanamadı." } });
  }
}
