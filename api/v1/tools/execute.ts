import { requireApiKey } from "../../_lib/auth";
import { tools } from "../../_lib/catalog";
import { executeTool, validateToolInput } from "../../_lib/tools";
import { handleOptions, json, methodNotAllowed, parseBody } from "../../_lib/http";
import { supabaseRequest } from "../../_lib/supabase";

export default async function handler(req: any, res: any) {
  if (handleOptions(req, res)) return;
  if (req.method !== "POST") return methodNotAllowed(res, ["POST", "OPTIONS"]);
  const started = Date.now();
  try {
    const key = await requireApiKey(req);
    if (!key) return json(res, 401, { success: false, error: { code: "INVALID_API_KEY", message: "Geçersiz veya iptal edilmiş API anahtarı." } });
    const body = parseBody(req);
    if (JSON.stringify(body).length > 120000) return json(res, 413, { success: false, error: { code: "PAYLOAD_TOO_LARGE", message: "İstek gövdesi çok büyük." } });
    const tool = tools.find((item) => item.name === body.tool);
    if (!tool) return json(res, 404, { success: false, error: { code: "TOOL_NOT_FOUND", message: "Araç bulunamadı." } });
    const validationError = validateToolInput(body.tool, body.params);
    if (validationError) return json(res, 400, { success: false, error: { code: "INVALID_PARAMS", message: validationError } });

    const allowed = await supabaseRequest("/rest/v1/rpc/check_api_rate_limit", { method: "POST", body: JSON.stringify({ p_api_key_id: key.id, p_limit: 60, p_window_seconds: 60 }) });
    if (allowed !== true) return json(res, 429, { success: false, error: { code: "RATE_LIMITED", message: "Dakikada 60 istek sınırına ulaşıldı." } });

    const charged = await supabaseRequest("/rest/v1/rpc/consume_api_credit", { method: "POST", body: JSON.stringify({ p_user_id: key.user_id, p_api_key_id: key.id, p_tool_name: tool.name, p_cost: tool.credits }) });
    const usage = Array.isArray(charged) ? charged[0] : charged;
    if (!usage?.usage_id) return json(res, 402, { success: false, error: { code: "INSUFFICIENT_CREDITS", message: "Yeterli krediniz bulunmuyor." } });

    try {
      const data = executeTool(tool.name, body.params);
      const duration = Date.now() - started;
      await supabaseRequest("/rest/v1/rpc/settle_api_usage", { method: "POST", body: JSON.stringify({ p_usage_id: usage.usage_id, p_status: "succeeded", p_duration_ms: duration, p_error_code: null }) });
      await supabaseRequest(`/rest/v1/api_keys?id=eq.${key.id}`, { method: "PATCH", body: JSON.stringify({ last_used_at: new Date().toISOString() }), headers: { Prefer: "return=minimal" } });
      return json(res, 200, { success: true, tool: tool.name, credits_used: tool.credits, remaining_credits: usage.remaining_credits, duration_ms: duration, data });
    } catch (error: any) {
      await supabaseRequest("/rest/v1/rpc/settle_api_usage", { method: "POST", body: JSON.stringify({ p_usage_id: usage.usage_id, p_status: "failed", p_duration_ms: Date.now() - started, p_error_code: "TOOL_EXECUTION_FAILED" }) });
      return json(res, 422, { success: false, error: { code: "TOOL_EXECUTION_FAILED", message: error.message || "Araç çalıştırılamadı." } });
    }
  } catch (error: any) {
    if (error.message === "SUPABASE_NOT_CONFIGURED") return json(res, 503, { success: false, error: { code: "BACKEND_NOT_CONFIGURED", message: "API servisi henüz Supabase bağlantısı için yapılandırılmadı." } });
    if (error.message === "INSUFFICIENT_CREDITS") return json(res, 402, { success: false, error: { code: "INSUFFICIENT_CREDITS", message: "Yeterli krediniz bulunmuyor." } });
    return json(res, 500, { success: false, error: { code: "INTERNAL_ERROR", message: "İstek işlenirken sunucu hatası oluştu." } });
  }
}
