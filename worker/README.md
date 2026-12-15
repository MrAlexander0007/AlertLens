# AlertLens API Backend (Cloudflare Worker)

GitHub Pages is static hosting, so API keys can never live in the website
code — anyone could view-source and steal them, and most reputation APIs
block direct browser calls (CORS). This small Cloudflare Worker is the
backend: keys stay as Cloudflare **secrets**, the website only sends IOCs.

## Deploy (free tier is enough)

1. Go to https://dash.cloudflare.com → **Workers & Pages** → **Create** →
   **Create Worker**. Name it `alertlens-api`. Deploy the hello-world.
2. **Edit code** → delete everything → paste `alertlens-api.js` → **Deploy**.
3. Worker → **Settings → Variables and Secrets** → add each key as a
   **Secret** (never as plain text, never in GitHub, never in chat):
   - `VIRUSTOTAL_API_KEY`
   - `ABUSEIPDB_API_KEY`
   - `SHODAN_API_KEY`
   - `URLSCAN_API_KEY`
   - `GREYNOISE_API_KEY`
   - `MALWAREBAZAAR_API_KEY` (optional)
   - `NVD_API_KEY` (optional — NVD works without a key, slower)
4. Your backend URL looks like
   `https://alertlens-api.<your-subdomain>.workers.dev`
   Open `<backend>/health` — it lists which providers are configured
   (true/false only, never key values).
5. On https://mralexander0007.github.io/AlertLens/ analyze an alert,
   paste the backend URL in the **API Enrichment** box, click
   **Enrich IOCs via APIs**. The URL is saved in your browser only.

## Safety

- CORS allows only the AlertLens website and localhost.
- Only public IPs, domains, hashes and CVEs are accepted (max 5 each);
  private IPs are rejected. Alert text itself is never sent — only IOCs.
- Enrichment sends IOCs to third-party services. Follow your
  organisation's policy before enriching IOCs from a real incident.
- Rotate a key immediately if it is ever pasted in chat or committed.
