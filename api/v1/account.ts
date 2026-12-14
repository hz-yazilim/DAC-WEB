import { requireUser } from "../_lib/auth";
import { handleOptions, json, methodNotAllowed } from "../_lib/http";
import { supabaseRequest } from "../_lib/supabase";

export default async function handler(req: any, res: any) {
  if (handleOptions(req, res)) return;
  if (req.method !== "GET") return methodNotAllowed(res, ["GET", "OPTIONS"]);
  try {
    const user = await requireUser(req);
    if (!user) return json(res, 401, { success: false, error: { code: "UNAUTHENTICATED", message: "Giriş yapmalısınız." } });
    const rows = await supabaseRequest(`/rest/v1/credit_accounts?user_id=eq.${user.id}&select=balance,updated_at`);
    const account = Array.isArray(rows) ? rows[0] : null;
    const usage = await supabaseRequest(`/rest/v1/api_usage?user_id=eq.${user.id}&select=id,status,credits_charged,created_at&order=created_at.desc&limit=100`);
    return json(res, 200, { success: true, account: account || { balance: 0 }, recent_usage: usage || [] });
  } catch (error: any) {
    if (error.message === "SUPABASE_NOT_CONFIGURED") return json(res, 503, { success: false, error: { code: "BACKEND_NOT_CONFIGURED", message: "Supabase bağlantısı henüz yapılandırılmadı." } });
    return json(res, 500, { success: false, error: { code: "INTERNAL_ERROR", message: "Hesap bilgileri alınamadı." } });
  }
}
