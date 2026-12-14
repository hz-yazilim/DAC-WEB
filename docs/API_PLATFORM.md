# DACWEB API Platform — Foundation

This repository keeps the existing DACWEB landing page and adds a server-side API foundation.

## Current endpoints

- `GET /api/v1/tools` — public tool catalog and JSON input schemas.
- `POST /api/v1/tools/execute` — execute a tool with a DACWEB API key.
- `GET /api/v1/keys` — list the signed-in user's key metadata.
- `POST /api/v1/keys` — create a key (the secret is returned once).
- `DELETE /api/v1/keys?id=<uuid>` — revoke one of the signed-in user's keys.
- `GET /api/v1/account` — credit balance and recent usage.

## First tool set

| Tool | Purpose | Credits |
|---|---|---:|
| `json.validate` | Validate JSON text | 1 |
| `json.transform` | Pretty/minify/sort/pick JSON | 1 |
| `html.markdown` | Convert HTML to Markdown | 1 |
| `seo.analyze` | Inspect basic SEO metadata | 1 |
| `url.inspect` | Parse a URL without making a network request | 1 |

No tool in this first release fetches arbitrary URLs or executes user-supplied code. This deliberately avoids SSRF and untrusted-code execution in the initial launch.

## Supabase setup

1. Create a dedicated Supabase project for DACWEB in the desired organization and region.
2. Run `supabase/setup.sql` once in the Supabase SQL Editor.
3. Configure these Vercel server-side environment variables for Production and Preview:
   - `SUPABASE_URL`
   - `SUPABASE_PUBLISHABLE_KEY` (or legacy `SUPABASE_ANON_KEY`)
   - `SUPABASE_SECRET_KEY` (or legacy `SUPABASE_SERVICE_ROLE_KEY`)
4. Never add the secret/service-role key to a `VITE_*` variable or browser bundle.
5. Configure Supabase Auth providers and redirect URLs for `https://dacweb.tr` and the Vercel preview domains.

New accounts receive 1,000 starter credits. The rate limit is 60 tool executions per API key per minute. Failed executions are refunded through a database transaction.

## Execute a tool

```http
POST /api/v1/tools/execute
Authorization: Bearer dac_live_YOUR_SECRET
Content-Type: application/json

{
  "tool": "json.validate",
  "params": { "json": "{\"ready\":true}" }
}
```

## Security model

- API keys are generated server-side and only SHA-256 hashes are stored.
- Raw API keys are shown once, at creation.
- Key management uses a verified Supabase Auth user token.
- API key, credit, usage and ledger operations use the server-only service-role key.
- Credit deduction and usage creation are atomic database operations.
- Failed tool executions are refunded.
- RLS is enabled on user-owned tables; key rows are not readable by client roles.
- Internal rate-limit storage and the auth trigger live in a non-exposed schema. The PostgREST RPC entrypoints are in `public`, but EXECUTE is revoked from `PUBLIC`, `anon` and `authenticated` and granted only to `service_role`.

## Not yet configured

The connected Supabase account currently has no DACWEB project. This code remains unconfigured until a dedicated project exists and its server-side environment variables are set in Vercel.
