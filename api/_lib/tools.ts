import { tools } from "./catalog";

function getTool(name: string) { return tools.find((tool) => tool.name === name); }
function decodeEntities(value: string) {
  return value.replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'");
}
function sortDeep(value: any): any {
  if (Array.isArray(value)) return value.map(sortDeep);
  if (value && typeof value === "object") return Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortDeep(value[key])]));
  return value;
}
function getPath(source: any, path: string) {
  return path.split(".").filter(Boolean).reduce((value, part) => value == null ? undefined : value[part], source);
}
function htmlToMarkdown(html: string) {
  return decodeEntities(html
    .replace(/<(script|style|noscript|svg|iframe)[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<!--([\s\S]*?)-->/g, " ")
    .replace(/<h1[^>]*>/gi, "\n# ").replace(/<\/h1>/gi, "\n")
    .replace(/<h2[^>]*>/gi, "\n## ").replace(/<\/h2>/gi, "\n")
    .replace(/<h3[^>]*>/gi, "\n### ").replace(/<\/h3>/gi, "\n")
    .replace(/<li[^>]*>/gi, "\n- ").replace(/<\/(li|ul|ol)>/gi, "\n")
    .replace(/<br\s*\/?\s*>/gi, "\n").replace(/<\/(p|div|section|article|header|footer)>/gi, "\n\n")
    .replace(/<[^>]+>/g, " ").replace(/[ \t]+/g, " ").replace(/ *\n */g, "\n").replace(/\n{3,}/g, "\n\n").trim());
}
function analyzeSeo(html: string) {
  const first = (pattern: RegExp) => html.match(pattern)?.[1]?.trim() || null;
  const title = first(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const description = first(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["'][^>]*>/i) || first(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["'][^>]*>/i);
  const canonical = first(/<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["'][^>]*>/i) || first(/<link[^>]+href=["']([^"']+)["'][^>]+rel=["']canonical["'][^>]*>/i);
  const h1 = [...html.matchAll(/<h1\b[^>]*>([\s\S]*?)<\/h1>/gi)].map((m) => decodeEntities(m[1].replace(/<[^>]+>/g, " ").trim()));
  const images = [...html.matchAll(/<img\b([^>]*)>/gi)];
  const missingAlt = images.filter((m) => !/\balt\s*=\s*["'][^"']*["']/i.test(m[1])).length;
  const score = [title ? 1 : 0, description ? 1 : 0, canonical ? 1 : 0, h1.length === 1 ? 1 : 0, missingAlt === 0 ? 1 : 0].reduce((a,b)=>a+b,0);
  return { score, max_score: 5, title, title_length: title?.length ?? 0, description, description_length: description?.length ?? 0, canonical, h1_count: h1.length, h1, image_count: images.length, images_missing_alt: missingAlt, checks: { title: Boolean(title), meta_description: Boolean(description), canonical: Boolean(canonical), exactly_one_h1: h1.length === 1, all_images_have_alt: missingAlt === 0 } };
}
export function validateToolInput(name: string, params: any): string | null {
  const tool = getTool(name);
  if (!tool) return "Bilinmeyen araç.";
  if (!params || typeof params !== "object" || Array.isArray(params)) return "params bir JSON nesnesi olmalıdır.";
  if (name === "json.validate" && (typeof params.json !== "string" || params.json.length > 100000)) return "json alanı en fazla 100 KB metin olmalıdır.";
  if (name === "json.transform" && (params.operation === undefined || !["pretty","minify","sort_keys","pick"].includes(params.operation))) return "Geçersiz JSON dönüştürme işlemi.";
  if (name === "json.transform" && params.operation === "pick" && (!Array.isArray(params.paths) || params.paths.length > 100 || params.paths.some((p: any) => typeof p !== "string"))) return "pick işlemi için paths metin dizisi olmalıdır.";
  if ((name === "html.markdown" || name === "seo.analyze") && (typeof params.html !== "string" || params.html.length > 100000)) return "html alanı en fazla 100 KB metin olmalıdır.";
  if (name === "url.inspect" && (typeof params.url !== "string" || params.url.length > 2048)) return "url alanı en fazla 2048 karakter olmalıdır.";
  return null;
}
export function executeTool(name: string, params: any): any {
  if (name === "json.validate") {
    try { const parsed = JSON.parse(params.json); return { valid: true, type: Array.isArray(parsed) ? "array" : parsed === null ? "null" : typeof parsed }; }
    catch (error: any) { return { valid: false, error: error.message }; }
  }
  if (name === "json.transform") {
    const source = typeof params.json === "string" ? JSON.parse(params.json) : params.json;
    if (params.operation === "pretty") return { result: JSON.stringify(source, null, 2) };
    if (params.operation === "minify") return { result: JSON.stringify(source) };
    if (params.operation === "sort_keys") return { result: sortDeep(source) };
    const result: Record<string, unknown> = {};
    for (const path of params.paths) { const value = getPath(source, path); if (value !== undefined) result[path] = value; }
    return { result };
  }
  if (name === "html.markdown") return { markdown: htmlToMarkdown(params.html) };
  if (name === "seo.analyze") return analyzeSeo(params.html);
  if (name === "url.inspect") {
    const parsed = new URL(params.url);
    if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Yalnızca HTTP ve HTTPS URL'leri desteklenir.");
    return { protocol: parsed.protocol, hostname: parsed.hostname, port: parsed.port || null, pathname: parsed.pathname, query_parameters: [...parsed.searchParams.keys()], hash_present: Boolean(parsed.hash), https: parsed.protocol === "https:" };
  }
  throw new Error("TOOL_NOT_FOUND");
}
