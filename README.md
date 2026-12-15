# AlertLens — SOC Alert Triage Tool

![AlertLens](banner.png)

**Paste any SOC alert. Get IOCs, MITRE findings, an explainable risk score, and a ready-to-paste ticket report in seconds.**

## 🌐 Live Website — No Install

**Use AlertLens free in your browser: https://mralexander0007.github.io/AlertLens/**

Click **Load Sample → Analyze Alert**. Analysis runs 100% in your browser (HTML/CSS/JavaScript) — alert text is never sent to any server.

Created by **Alexander** — Cyber Security Engineer, Bug Bounty Hunter, SOC Analyst.
[LinkedIn](https://www.linkedin.com/in/bhargavinfo/) · Creator of [DorkHunter](https://github.com/MrAlexander0007/DorkHunter)


## Results / Proof of Concept

Real run on the built-in synthetic sample (v1.1.0): **Critical, 90/100**,
8 IOCs extracted, 3 MITRE findings (Encoded PowerShell `T1059.001`,
Brute Force `T1110`, Phishing `T1566`). Full steps, output and IOC table:
[POC.md](POC.md).

## Why AlertLens?

SOC L1/L2 triage is repetitive: copy IPs, domains, URLs and hashes out of an
alert, defang them, check reputation one by one, map the behaviour to MITRE,
decide severity, then write the ticket. AlertLens does that first pass for you
— locally, with every score point explained. The analyst still makes the
final true-positive / false-positive call.

## Features

- **IOC extraction** — IPv4 (public/private/loopback), domains, URLs, emails,
  MD5/SHA1/SHA256/SHA512 hashes, CVEs. Defanged input (`hxxp://evil[.]com`)
  is understood; output IOCs are defanged for safe sharing.
- **MITRE ATT&CK findings** — 18 suspicious-activity patterns: brute force,
  encoded PowerShell, credential dumping, ransomware, phishing, C2 beaconing,
  exfiltration, persistence, lateral movement, defence evasion, LOLBin
  downloads, privilege escalation, malware, impossible travel, suspicious DNS,
  exploitation attempts, and more — each with evidence snippet + action.
- **Explainable risk score** — 0–100, Low → Critical, with a line-by-line
  breakdown of every point. No black box.
- **Reputation links** — VirusTotal, AbuseIPDB, Shodan, GreyNoise, urlscan,
  MalwareBazaar, NVD — one click per IOC in the HTML report.
- **Optional API enrichment (opt-in)** — `--enrich` queries VirusTotal,
  AbuseIPDB and Shodan with your own keys from a local `.env`.
- **Reports** — `report.html` (browser, clickable), `ticket.txt`
  (copy-paste into your SOC ticket), `report.md`, `result.json`.
- **Private by default** — zero network calls unless you pass `--enrich`.
  Stdlib-only Python 3.10+, no `pip install`.

## Quick start — Local Web UI (HTML/CSS/JavaScript + Python)

```bash
python3 alertlens_web.py
# Open http://127.0.0.1:8766 in your browser
# Click "Load Sample" -> "Analyze Alert"
```

The Web UI runs locally only (127.0.0.1); alert text never leaves your machine.

## Quick start — CLI (Python)

```bash
# 1. Try the built-in synthetic sample
python3 alertlens.py --sample

# 2. Analyse an alert file
python3 alertlens.py samples/sample_alert.txt

# 3. Paste mode — paste alert text, then Ctrl-D
python3 alertlens.py --paste

# 4. Direct text
python3 alertlens.py --text "Event ID 4625 from 185.220.101.47, powershell -enc AAAA"
```

Reports land in `output/alert-<timestamp>/`. Open `report.html` in your
browser; paste `ticket.txt` into your ticket.

## API Enrichment (live reputation)

The website has an **Enrich IOCs via APIs** button for live VirusTotal,
AbuseIPDB, Shodan, urlscan, GreyNoise, MalwareBazaar and NVD results.
GitHub Pages is static, so keys can never live in the website code.
Deploy the free Cloudflare Worker backend in [`worker/`](worker/README.md),
add your API keys there as **secrets**, then paste the Worker URL into
the website once. Only IOCs are sent to the backend — never alert text.

## Optional: API enrichment (CLI)

```bash
cp .env.example .env   # add YOUR keys, never share/commit .env
python3 alertlens.py samples/sample_alert.txt --enrich
```

Supported keys: `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `URLSCAN_API_KEY`, `GREYNOISE_API_KEY`, `MALWAREBAZAAR_API_KEY`, `NVD_API_KEY`.
Enrichment sends IOCs (public IPs / hashes) to those services — that is why
it is opt-in. Follow your organisation's policy before sending any IOC from a
real incident to a third party.

## Safety / responsible use

- AlertLens is a **triage aid**, not a verdict machine. Confirm true/false
  positive before containment or closure.
- Do not paste real company secrets, credentials, or customer data into
  tickets/reports you share publicly. Redact first.
- Sample data in this repo is synthetic.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- Phishing email header analysis (SPF/DKIM/DMARC, Received chain)
- Windows Event Log / CSV / JSON log import
- Sigma-rule suggestions per finding
- SIEM query generation (Splunk SPL / Sentinel KQL) for IOC hunting


## Support AlertLens ☕

If AlertLens saves you triage time, you can support development:

- **PayPal:** [Donate](https://www.paypal.com/donate/?business=bhargavkalla1%40gmail.com&currency_code=USD) (bhargavkalla1@gmail.com)
- **Buy Me a Coffee:** [buymeacoffee.com/mralexander](https://buymeacoffee.com/mralexander)

## License

MIT — see [LICENSE](LICENSE).
