// AlertLens API enrichment backend — Cloudflare Worker
// Created by Alexander
//
// Why a backend? GitHub Pages is static hosting. API keys placed in
// website JavaScript would be public and stolen, and most reputation
// APIs block direct browser calls (CORS). This Worker holds the keys
// as Cloudflare secrets and proxies the lookups.
//
// Deploy: Cloudflare Dashboard > Workers & Pages > Create Worker >
// paste this file > Deploy. Then Settings > Variables and Secrets >
// add (as SECRET, never in code/GitHub/chat):
//   VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, SHODAN_API_KEY,
//   URLSCAN_API_KEY, GREYNOISE_API_KEY, MALWAREBAZAAR_API_KEY (optional),
//   NVD_API_KEY (optional)
//
// Endpoints:
//   GET  /health  -> {status, providers configured}
//   POST /enrich  -> {iocs:{ips:[],domains:[],urls:[],hashes:[],cves:[]}}
//                    returns {results:[{provider, indicator, summary}]}

const ALLOWED_ORIGINS = [
  "https://mralexander0007.github.io",
  "http://127.0.0.1:8766",
  "http://localhost:8766",
];

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allowed = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Content-Type": "application/json",
  };
}

function json(request, obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: corsHeaders(request) });
}

const IP_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DOMAIN_RE = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
const HASH_RE = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$|^[a-fA-F0-9]{128}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;

function isPublicIp(ip) {
  const p = ip.split(".").map(Number);
  if (p.some((n) => n > 255)) return false;
  if (p[0] === 10 || p[0] === 127 || p[0] === 0 || p[0] >= 224) return false;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return false;
  if (p[0] === 192 && p[1] === 168) return false;
  if (p[0] === 169 && p[1] === 254) return false;
  return true;
}

async function getJson(url, headers = {}, options = {}) {
  const resp = await fetch(url, { ...options, headers: { "User-Agent": "AlertLens/1.3", ...headers } });
  const text = await resp.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* keep null */ }
  return { status: resp.status, data };
}

function defang(v) {
  return String(v).replace("https://", "hxxps://").replace("http://", "hxxp://")
    .replace(/@/g, "[@]").replace(/\./g, "[.]");
}

async function enrichIp(ip, env, out) {
  if (env.ABUSEIPDB_API_KEY) {
    try {
      const { data } = await getJson(
        "https://api.abuseipdb.com/api/v2/check?ipAddress=" + encodeURIComponent(ip) + "&maxAgeInDays=90",
        { Key: env.ABUSEIPDB_API_KEY, Accept: "application/json" });
      const d = (data && data.data) || {};
      out.push({ provider: "AbuseIPDB", indicator: defang(ip),
        fields: { Confidence: (d.abuseConfidenceScore ?? "?") + "%", Reports: d.totalReports ?? "?",
          Country: d.countryCode ?? "?", ISP: d.isp ?? "?" },
        summary: `Abuse confidence ${d.abuseConfidenceScore ?? "?"}%, ${d.totalReports ?? "?"} reports, country ${d.countryCode ?? "?"}, ISP ${d.isp ?? "?"}` });
    } catch { out.push({ provider: "AbuseIPDB", indicator: defang(ip), summary: "lookup failed" }); }
  }
  if (env.VIRUSTOTAL_API_KEY) {
    try {
      const { data } = await getJson("https://www.virustotal.com/api/v3/ip_addresses/" + ip,
        { "x-apikey": env.VIRUSTOTAL_API_KEY });
      const s = data?.data?.attributes?.last_analysis_stats || {};
      out.push({ provider: "VirusTotal", indicator: defang(ip),
        fields: { Malicious: s.malicious ?? 0, Suspicious: s.suspicious ?? 0, Harmless: s.harmless ?? 0 },
        summary: `Malicious ${s.malicious ?? 0}, suspicious ${s.suspicious ?? 0}, harmless ${s.harmless ?? 0}` });
    } catch { out.push({ provider: "VirusTotal", indicator: defang(ip), summary: "lookup failed" }); }
  }
  if (env.SHODAN_API_KEY) {
    try {
      const { status, data } = await getJson(
        "https://api.shodan.io/shodan/host/" + ip + "?key=" + encodeURIComponent(env.SHODAN_API_KEY));
      if (status === 404) {
        out.push({ provider: "Shodan", indicator: defang(ip),
          fields: { Org: "—", Country: "—", "Open Ports": "No data" }, summary: "No Shodan data for this IP" });
      } else {
        const ports = (data?.ports || []).slice(0, 15).join(", ") || "none listed";
        out.push({ provider: "Shodan", indicator: defang(ip),
          fields: { Org: data?.org ?? "?", Country: data?.country_name ?? "?", "Open Ports": ports },
          summary: `Org ${data?.org ?? "?"}, country ${data?.country_name ?? "?"}, open ports: ${ports}` });
      }
    } catch { out.push({ provider: "Shodan", indicator: defang(ip), summary: "lookup failed" }); }
  }
  if (env.GREYNOISE_API_KEY) {
    try {
      const { data } = await getJson("https://api.greynoise.io/v3/community/" + ip,
        { key: env.GREYNOISE_API_KEY, Accept: "application/json" });
      out.push({ provider: "GreyNoise", indicator: defang(ip),
        fields: data?.noise
          ? { Classification: data.classification || "seen", Name: data.name || "unknown", Noise: "Yes" }
          : { Classification: "Not scanner noise", Name: "—", Noise: "No" },
        summary: data?.noise
          ? `Internet scanner/noise: ${data.classification || "seen"}, name ${data.name || "?"}`
          : "Not seen as internet-wide scanner noise" });
    } catch { out.push({ provider: "GreyNoise", indicator: defang(ip), summary: "lookup failed" }); }
  }
}

async function enrichDomain(domain, env, out) {
  if (env.VIRUSTOTAL_API_KEY) {
    try {
      const { data } = await getJson("https://www.virustotal.com/api/v3/domains/" + encodeURIComponent(domain),
        { "x-apikey": env.VIRUSTOTAL_API_KEY });
      const s = data?.data?.attributes?.last_analysis_stats || {};
      out.push({ provider: "VirusTotal", indicator: defang(domain),
        fields: { Malicious: s.malicious ?? 0, Suspicious: s.suspicious ?? 0, Harmless: s.harmless ?? 0 },
        summary: `Malicious ${s.malicious ?? 0}, suspicious ${s.suspicious ?? 0}, harmless ${s.harmless ?? 0}` });
    } catch { out.push({ provider: "VirusTotal", indicator: defang(domain), summary: "lookup failed" }); }
  }
  if (env.URLSCAN_API_KEY) {
    try {
      const { data } = await getJson(
        "https://urlscan.io/api/v1/search/?q=" + encodeURIComponent("domain:" + domain) + "&size=5",
        { "API-Key": env.URLSCAN_API_KEY });
      const total = data?.total ?? 0;
      const verdicts = (data?.results || []).map((r) => r.verdicts?.overall?.malicious).filter(Boolean).length;
      out.push({ provider: "urlscan", indicator: defang(domain),
        fields: { Scans: total, "Malicious Flags": verdicts },
        summary: `${total} scan(s) found${verdicts ? `, ${verdicts} flagged malicious in latest results` : ""}` });
    } catch { out.push({ provider: "urlscan", indicator: defang(domain), summary: "lookup failed" }); }
  }
}

async function enrichHash(hash, env, out) {
  if (env.VIRUSTOTAL_API_KEY) {
    try {
      const { status, data } = await getJson("https://www.virustotal.com/api/v3/files/" + hash,
        { "x-apikey": env.VIRUSTOTAL_API_KEY });
      if (status === 404) {
        out.push({ provider: "VirusTotal", indicator: hash.slice(0, 16) + "…",
          fields: { Malicious: "—", Suspicious: "—", Harmless: "—", Name: "Not found" },
          summary: "Not found in VirusTotal" });
      } else {
        const attrs = data?.data?.attributes || {};
        const s = attrs.last_analysis_stats || {};
        out.push({ provider: "VirusTotal", indicator: hash.slice(0, 16) + "…",
          fields: { Malicious: s.malicious ?? 0, Suspicious: s.suspicious ?? 0,
            Harmless: s.harmless ?? 0, Name: attrs.meaningful_name || "unknown" },
          summary: `Malicious ${s.malicious ?? 0}, suspicious ${s.suspicious ?? 0}, name ${attrs.meaningful_name || "unknown"}` });
      }
    } catch { out.push({ provider: "VirusTotal", indicator: hash.slice(0, 16) + "…", summary: "lookup failed" }); }
  }
  if (env.MALWAREBAZAAR_API_KEY) {
    try {
      const { data } = await getJson("https://mb-api.abuse.ch/api/v1/",
        { "Auth-Key": env.MALWAREBAZAAR_API_KEY, "Content-Type": "application/x-www-form-urlencoded" },
        { method: "POST", body: "query=get_info&hash=" + encodeURIComponent(hash) });
      if (data?.query_status === "ok" && data.data?.length) {
        const d = data.data[0];
        out.push({ provider: "MalwareBazaar", indicator: hash.slice(0, 16) + "…",
          fields: { Status: "Known malware", Signature: d.signature || d.file_type || "—",
            "First Seen": d.first_seen || "?" },
          summary: `Known malware sample: ${d.signature || d.file_type || "yes"}, first seen ${d.first_seen || "?"}` });
      } else {
        out.push({ provider: "MalwareBazaar", indicator: hash.slice(0, 16) + "…",
          fields: { Status: "Not found", Signature: "—", "First Seen": "—" },
          summary: "Not found in MalwareBazaar" });
      }
    } catch { out.push({ provider: "MalwareBazaar", indicator: hash.slice(0, 16) + "…", summary: "lookup failed" }); }
  }
}

async function enrichCve(cve, env, out) {
  try {
    const headers = env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {};
    const { data } = await getJson(
      "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + encodeURIComponent(cve), headers);
    const item = data?.vulnerabilities?.[0]?.cve;
    const metrics = item?.metrics || {};
    const cvss = metrics.cvssMetricV31?.[0]?.cvssData || metrics.cvssMetricV30?.[0]?.cvssData ||
      metrics.cvssMetricV2?.[0]?.cvssData;
    out.push({ provider: "NVD", indicator: cve.toUpperCase(),
      fields: item
        ? { CVSS: cvss?.baseScore ?? "?", Severity: cvss?.baseSeverity ?? "?",
            Description: (item.descriptions?.[0]?.value || "").slice(0, 140) }
        : { CVSS: "—", Severity: "Not found", Description: "—" },
      summary: item
        ? `CVSS ${cvss?.baseScore ?? "?"} (${cvss?.baseSeverity ?? "?"}) — ${(item.descriptions?.[0]?.value || "").slice(0, 140)}`
        : "Not found in NVD" });
  } catch { out.push({ provider: "NVD", indicator: cve.toUpperCase(), summary: "lookup failed" }); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }
    const providers = {
      VirusTotal: Boolean(env.VIRUSTOTAL_API_KEY),
      AbuseIPDB: Boolean(env.ABUSEIPDB_API_KEY),
      Shodan: Boolean(env.SHODAN_API_KEY),
      urlscan: Boolean(env.URLSCAN_API_KEY),
      GreyNoise: Boolean(env.GREYNOISE_API_KEY),
      MalwareBazaar: Boolean(env.MALWAREBAZAAR_API_KEY),
      NVD: true,
    };
    if (url.pathname === "/daily") {
      try {
        const resp = await fetch("https://feodotracker.abuse.ch/downloads/ipblocklist.json",
          { headers: { "User-Agent": "AlertLens/1.7" } });
        const list = await resp.json();
        const iocs = (Array.isArray(list) ? list : []).slice(0, 25).map((r) => ({
          ip: String(r.ip_address || "").replace(/\./g, "[.]"),
          port: r.port ?? "—", status: r.status || "—",
          malware: r.malware || "—", country: r.country || "—",
          asName: r.as_name || "—", firstSeen: r.first_seen || "—",
        }));
        return json(request, { date: new Date().toISOString().slice(0, 10),
          source: "Feodo Tracker (abuse.ch)", count: iocs.length, iocs });
      } catch {
        return json(request, { error: "Daily feed temporarily unavailable" }, 502);
      }
    }
    if (url.pathname === "/health" || url.pathname === "/") {
      return json(request, { tool: "AlertLens API", status: "ok", providers });
    }
    if (url.pathname !== "/enrich" || request.method !== "POST") {
      return json(request, { error: "Not found. Use GET /health or POST /enrich" }, 404);
    }
    let body;
    try { body = await request.json(); } catch {
      return json(request, { error: "Invalid JSON" }, 400);
    }
    const iocs = body.iocs || {};
    const ips = (iocs.ips || []).filter((v) => IP_RE.test(v) && isPublicIp(v)).slice(0, 5);
    const domains = (iocs.domains || []).filter((v) => DOMAIN_RE.test(v)).slice(0, 5);
    const hashes = (iocs.hashes || []).filter((v) => HASH_RE.test(v)).slice(0, 5);
    const cves = (iocs.cves || []).filter((v) => CVE_RE.test(v)).slice(0, 5);
    if (!ips.length && !domains.length && !hashes.length && !cves.length) {
      return json(request, { error: "No enrichable IOCs (public IPs, domains, hashes, CVEs)" }, 400);
    }
    const results = [];
    await Promise.all([
      ...ips.map((ip) => enrichIp(ip, env, results)),
      ...domains.map((d) => enrichDomain(d, env, results)),
      ...hashes.map((h) => enrichHash(h, env, results)),
      ...cves.map((c) => enrichCve(c, env, results)),
    ]);
    return json(request, { providers, results });
  },
};
