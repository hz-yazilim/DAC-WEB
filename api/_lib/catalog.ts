export const tools = [
  {
    name: "json.validate", description: "JSON metninin geçerli olup olmadığını ve hata konumunu denetler.", credits: 1,
    inputSchema: { type: "object", additionalProperties: false, required: ["json"], properties: { json: { type: "string", maxLength: 100000 } } }
  },
  {
    name: "json.transform", description: "JSON verisini biçimlendirir, küçültür, anahtarları sıralar veya alan seçer.", credits: 1,
    inputSchema: { type: "object", additionalProperties: false, required: ["json", "operation"], properties: { json: {}, operation: { type: "string", enum: ["pretty", "minify", "sort_keys", "pick"] }, paths: { type: "array", items: { type: "string" }, maxItems: 100 } } }
  },
  {
    name: "html.markdown", description: "HTML içeriğini sade Markdown metnine dönüştürür.", credits: 1,
    inputSchema: { type: "object", additionalProperties: false, required: ["html"], properties: { html: { type: "string", maxLength: 100000 } } }
  },
  {
    name: "seo.analyze", description: "HTML içindeki temel SEO öğelerini analiz eder.", credits: 1,
    inputSchema: { type: "object", additionalProperties: false, required: ["html"], properties: { html: { type: "string", maxLength: 100000 } } }
  },
  {
    name: "url.inspect", description: "Bir URL'yi ağ isteği göndermeden ayrıştırır ve bileşenlerini döndürür.", credits: 1,
    inputSchema: { type: "object", additionalProperties: false, required: ["url"], properties: { url: { type: "string", maxLength: 2048 } } }
  }
] as const;
