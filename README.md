# SiteLeakScan

Live SEO, Redirect & AI-Readiness Leak Scanner + **Instant Copy-Paste Fix Code Generator**, built to run 100% on the **Cloudflare Workers Free Tier**.

## Features

- **Strict SSRF Protection (`src/scanner.ts`)**: Validates both user-submitted domains and every intermediate redirect hop; blocks raw IPv4/IPv6 addresses (including obfuscated numeric/hex/octal IPs), private/reserved ranges, `localhost`, `.local`, `.internal`, embedded credentials, and non-standard ports.
- **4 Parallel Edge Audits**:
  1. **HTTPS & Apex/WWW Duplicate Host Leak Check**: Probes `http://`, `https://`, and `https://www.` with `redirect: "manual"` and a strict 6s `AbortController` timeout.
  2. **HTML On-Page SEO & JSON-LD Schema Audit**: Parses `<title>`, meta description, canonical host alignment, `robots` / `X-Robots-Tag` `noindex`, `<h1>`, OpenGraph tags, and JSON-LD blocks (stream-bounded to 256 KB).
  3. **Robots.txt, Sitemap & AI-Bot Readiness**: Parses RFC 9309 directives for `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, and `CCBot`, checks `Sitemap:`, and validates `/llms.txt` against HTML soft-404s.
  4. **Security & Performance Headers Audit**: Inspects HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control`, `Server`, `CF-Ray`, and `X-Powered-By`.
- **Instant Copy-Paste Fix Code Generator (`src/fix-generator.ts`)**: Dynamically generates copy-paste & downloadable `robots.txt`, pre-filled `llms.txt`, Cloudflare `_headers`, Cloudflare Redirect Rule expressions, and `<head>` SEO/JSON-LD snippets strictly from failed/warning checks.
- **Zero-Thin-Content SEO Routing (`src/index.ts`, `src/ui.ts`)**: Public `/report/:domain` pages are automatically marked `noindex` unless a complete, valid report is persisted in KV. Includes `/about`, `/privacy-policy`, `/terms`, `/contact`, `/robots.txt`, `/sitemap.xml`, and `/ads.txt`.

## Local Commands

```powershell
npm.cmd install
npm.cmd run typecheck
node scripts/test-scanner.mjs
npx.cmd wrangler deploy --dry-run
npm.cmd run dev
```

## Optional KV Caching

To enable persistent report caching, dynamic report URLs in `/sitemap.xml`, and distributed per-IP rate limiting:

```powershell
npx.cmd wrangler kv namespace create SCAN_KV
```

Then uncomment the `[[kv_namespaces]]` block in `wrangler.toml` with the returned namespace ID and deploy:

```powershell
npm.cmd run deploy
```
