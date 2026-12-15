#!/usr/bin/env python3
"""
AlertLens Web UI - HTML/CSS/JavaScript frontend, Python brain.
Created by Alexander (Bhargav Subrahmanyam)

Run:  python3 alertlens_web.py
Then: open http://127.0.0.1:8766 in your browser.

Local only by default (127.0.0.1). Analysis runs on your own machine;
no alert text is sent anywhere. Reputation links open only when clicked.
Stdlib only, Python 3.10+.
"""

import argparse
import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import alertlens as al

MAX_BODY = 200_000  # bytes; alerts are text, this is plenty


def build_payload(text: str) -> dict:
    """Run triage and shape the result for the web UI."""
    result = al.analyze(text)
    display = []
    groups = [
        ("IP", [(f"{al.defang(i['value'])} ({i['scope']})", "ip", i["value"])
                for i in result["iocs"]["ips"]]),
        ("Domain", [(al.defang(d), "domain", d) for d in result["iocs"]["domains"]]),
        ("URL", [(al.defang(u), "url", u) for u in result["iocs"]["urls"]]),
        ("Email", [(al.defang(e), "email", e) for e in result["iocs"]["emails"]]),
        ("Hash", [(f"{h['type']} {h['value']}", "hash", h["value"])
                  for h in result["iocs"]["hashes"]]),
        ("CVE", [(c, "cve", c) for c in result["iocs"]["cves"]]),
    ]
    for label, items in groups:
        for shown, kind, raw in items:
            display.append({
                "type": label,
                "display": shown,
                "links": [{"name": n, "url": u} for n, u in al.reputation_links(kind, raw)],
            })
    result["display_iocs"] = display
    result["ticket"] = al.ticket_report(result)
    return result


PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AlertLens — SOC Alert Triage</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, "Segoe UI", Arial, sans-serif; background:#0b1220;
         color:#e5eefc; margin:0; padding:24px; line-height:1.5; }
  .wrap { max-width:1080px; margin:auto; }
  h1 { margin:0; font-size:34px; } h1 span { color:#22d3ee; }
  .sub { color:#94a3b8; margin:4px 0 18px; }
  .card { background:#111c33; border:1px solid #1e3a5f; border-radius:14px;
          padding:18px; margin-top:16px; }
  textarea { width:100%; min-height:170px; background:#0b1220; color:#e5eefc;
             border:1px solid #1e3a5f; border-radius:10px; padding:12px;
             font-family:ui-monospace, Consolas, monospace; font-size:14px; }
  button { border:0; border-radius:10px; padding:11px 18px; font-weight:700;
           cursor:pointer; margin:10px 8px 0 0; font-size:15px; }
  .primary { background:#22d3ee; color:#082f3a; }
  .ghost { background:#1e293b; color:#e5eefc; border:1px solid #334155; }
  button:hover { filter:brightness(1.12); }
  .badge { display:inline-block; font-weight:800; padding:7px 16px;
           border-radius:999px; font-size:19px; color:#0b1220; }
  .bar { height:14px; background:#1e293b; border-radius:999px; overflow:hidden; margin-top:12px; }
  .bar > div { height:100%; transition:width .4s; }
  h2 { color:#7dd3fc; margin:6px 0 10px; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid #1e3a5f; vertical-align:top; }
  th { color:#7dd3fc; } a { color:#38bdf8; }
  code { word-break:break-all; color:#a5f3fc; }
  .finding { border-left:4px solid #f97316; padding:8px 12px; margin:10px 0; background:#0f1a30; }
  .mitre { color:#fbbf24; font-weight:700; }
  #ticket { min-height:190px; }
  .hidden { display:none; }
  footer { color:#64748b; margin-top:26px; font-size:13px; }
  .err { color:#f87171; font-weight:600; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Alert<span>Lens</span></h1>
  <div class="sub">SOC Alert Triage — paste an alert, get IOCs, MITRE findings,
  an explainable risk score and a ready ticket report. Runs 100% locally.</div>

  <div class="card">
    <textarea id="alert" placeholder="Paste SOC alert / log / email text here..."></textarea>
    <div>
      <button class="primary" id="analyze">Analyze Alert</button>
      <button class="ghost" id="sample">Load Sample</button>
      <button class="ghost" id="clear">Clear</button>
    </div>
    <div class="err" id="error"></div>
  </div>

  <div id="results" class="hidden">
    <div class="card">
      <span class="badge" id="badge"></span>
      <div class="bar"><div id="barfill"></div></div>
      <h2>Why this score</h2>
      <ul id="breakdown"></ul>
    </div>
    <div class="card"><h2>Findings (MITRE ATT&amp;CK)</h2><div id="findings"></div></div>
    <div class="card"><h2>IOCs (defanged)</h2>
      <table><thead><tr><th>Type</th><th>Indicator</th><th>Reputation checks</th></tr></thead>
      <tbody id="iocs"></tbody></table>
    </div>
    <div class="card"><h2>Recommended next steps</h2><ol id="steps"></ol></div>
    <div class="card"><h2>Ticket report (copy-paste)</h2>
      <textarea id="ticket" readonly></textarea>
      <button class="primary" id="copy">Copy Ticket Report</button>
      <span id="copied"></span>
    </div>
  </div>

  <footer>Created by Alexander (Bhargav Subrahmanyam) · AlertLens ·
  Triage aid only — analyst confirms true/false positive.</footer>
</div>
<script>
const COLORS = {Critical:"#ef4444", High:"#f97316", Medium:"#eab308",
                Low:"#22c55e", Informational:"#38bdf8"};
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

$("sample").onclick = async () => {
  const r = await fetch("/api/sample");
  $("alert").value = (await r.json()).text;
};
$("clear").onclick = () => {
  $("alert").value = ""; $("results").classList.add("hidden"); $("error").textContent = "";
};
$("copy").onclick = async () => {
  await navigator.clipboard.writeText($("ticket").value);
  $("copied").textContent = "Copied!";
};
$("analyze").onclick = async () => {
  $("error").textContent = "";
  const text = $("alert").value.trim();
  if (!text) { $("error").textContent = "Paste an alert first, or click Load Sample."; return; }
  const r = await fetch("/api/analyze", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({text})
  });
  const a = await r.json();
  if (!r.ok) { $("error").textContent = a.error || "Analysis failed."; return; }

  const color = COLORS[a.verdict] || "#38bdf8";
  $("badge").textContent = a.verdict + " · " + a.score + "/100 · " +
    a.ioc_count + " IOCs · " + a.findings.length + " findings";
  $("badge").style.background = color;
  $("barfill").style.width = a.score + "%";
  $("barfill").style.background = color;
  $("breakdown").innerHTML = a.score_breakdown.length
    ? a.score_breakdown.map(b => "<li>" + esc(b) + "</li>").join("")
    : "<li>No scoring factors.</li>";
  $("findings").innerHTML = a.findings.length
    ? a.findings.map(f =>
        '<div class="finding"><strong>' + esc(f.title) + '</strong> ' +
        '<span class="mitre">' + esc(f.mitre_id) + " " + esc(f.mitre_name) + "</span> (+" + f.weight + ")" +
        "<br><code>" + esc(f.evidence) + "</code><br>" + esc(f.action) + "</div>").join("")
    : "<p>No known pattern matched. Manual review still required.</p>";
  $("iocs").innerHTML = a.display_iocs.length
    ? a.display_iocs.map(i =>
        "<tr><td>" + esc(i.type) + "</td><td><code>" + esc(i.display) + "</code></td><td>" +
        i.links.map(l => '<a href="' + esc(l.url) + '" target="_blank" rel="noopener">' +
          esc(l.name) + "</a>").join(" · ") + "</td></tr>").join("")
    : '<tr><td colspan="3">No IOCs found.</td></tr>';
  $("steps").innerHTML = a.next_steps.map(s => "<li>" + esc(s) + "</li>").join("");
  $("ticket").value = a.ticket;
  $("results").classList.remove("hidden");
  $("results").scrollIntoView({behavior:"smooth"});
};
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = f"AlertLens/{al.VERSION}"

    def _send(self, code: int, body: bytes, content_type: str):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

    def do_GET(self):  # noqa: N802 - http.server API
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif self.path == "/api/sample":
            self._json(200, {"text": al.SAMPLE_ALERT})
        elif self.path == "/api/health":
            self._json(200, {"tool": "AlertLens", "version": al.VERSION, "status": "ok"})
        else:
            self._json(404, {"error": "Not found"})

    def do_POST(self):  # noqa: N802 - http.server API
        if self.path != "/api/analyze":
            self._json(404, {"error": "Not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self._json(413, {"error": f"Alert text must be 1-{MAX_BODY} bytes."})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            text = str(payload.get("text", "")).strip()
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"error": "Invalid JSON body."})
            return
        if not text:
            self._json(400, {"error": "No alert text supplied."})
            return
        self._json(200, build_payload(text))

    def log_message(self, fmt, *args):  # keep terminal clean
        pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="alertlens_web",
        description="AlertLens Web UI (local only by default)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1 = this machine only)")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--open", action="store_true", help="open browser automatically")
    args = parser.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: binding beyond localhost exposes the UI to your network. "
              "Only do this on a trusted network.")
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}"
    print(f"AlertLens Web UI v{al.VERSION}")
    print(f"Open in your browser: {url}")
    print("Press Ctrl-C to stop.")
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
