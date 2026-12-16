# AlertLens - SOC Alert Triage Tool

![AlertLens](banner.png)

**Paste any SOC alert. Get IOCs, MITRE findings, an explainable risk score, live reputation dashboards, deep analysis, and a designed PDF / DOCX report in seconds.**

## Live Website - No Install

**Use AlertLens free in your browser: https://mralexander0007.github.io/AlertLens/**

Try the 10-second auto demo: https://mralexander0007.github.io/AlertLens/?demo=1

Click **Load Sample -> Analyze Alert**. Triage runs in your browser. Live enrichment sends only the extracted IOCs (never the alert text) to the AlertLens backend, which checks them against VirusTotal, AbuseIPDB, Shodan, GreyNoise, MalwareBazaar and NVD. Untick auto-enrich for sensitive internal alerts. urlscan is coming soon.

Created by **Alexander** - Cyber Security Engineer, Bug Bounty Hunter, SOC Analyst.
[LinkedIn](https://www.linkedin.com/in/bhargavinfo/) - Creator of [DorkHunter](https://github.com/MrAlexander0007/DorkHunter)

## Results / Proof of Concept

Real run on the built-in synthetic sample (v1.9.0): **Critical, 90/100**,
8 IOCs extracted, 3 MITRE findings (Encoded PowerShell `T1059.001`,
Brute Force `T1110`, Phishing `T1566`), live provider tables, deep
analysis, and a designed PDF report download. Full steps and IOC table:
[POC.md](POC.md).

## Why AlertLens?

SOC L1/L2 triage is repetitive: copy IPs, domains, URLs and hashes out of an
alert, defang them, check reputation one by one, map the behaviour to MITRE,
decide severity, then write the ticket. AlertLens does that first pass for you
- with every score point explained. The analyst still makes the final
true-positive / false-positive call.

## Features

- **IOC extraction** - IPv4 (public/private/loopback), domains, URLs, emails,
  MD5/SHA1/SHA256/SHA512 hashes, CVEs. Defanged input (`hxxp://evil[.]com`)
  is understood; output IOCs are defanged for safe sharing.
- **MITRE ATT&CK findings** - 18 suspicious-activity patterns: brute force,
  encoded PowerShell, credential dumping, ransomware, phishing, C2 beaconing,
  exfiltration, persistence, lateral movement, defence evasion, LOLBin
  downloads, privilege escalation, malware, impossible travel, suspicious DNS,
  exploitation attempts, and more - each with evidence snippet + action.
- **Explainable risk score** - 0-100, Low to Critical, with a line-by-line
  breakdown of every point. No black box.
- **Live reputation dashboards** - a separate clean table per provider:
  VirusTotal, AbuseIPDB, Shodan, GreyNoise, MalwareBazaar and NVD
  (full CVE description + CVSS). urlscan coming soon.
- **Deep analysis** - executive summary with confidence, MITRE attack chain
  with evidence, scope / IOC inventory, findings detail, false positive
  checks, and evidence gaps / next telemetry.
- **Detection content** - a Sigma rule, a Splunk SPL hunt query, and a
  Microsoft Defender KQL hunt query generated from the alert.
- **Response playbook** - Contain / Eradicate / Recover / Validate steps,
  plus a ready-to-paste ticket report for your SOC queue.
- **Designed report download** - one click gives a full PDF or DOCX report
  with the AlertLens logo, verdict badge, section bars, watermark, footer
  and page numbers. Not plain text.
- **Daily IOC feed + checker pages** - a daily indicator feed, plus IP,
  domain, hash and CVE checker pages:
  https://mralexander0007.github.io/AlertLens/daily-ioc.html
- **Private by design** - alert text stays in your browser. Only IOCs are
  sent for live enrichment, and you can untick auto-enrich. The Python CLI
  makes zero network calls unless you pass `--enrich` with your own keys.
  Stdlib-only Python 3.10+, no `pip install`.

## Quick start - Local Web UI (HTML/CSS/JavaScript + Python)

```bash
python3 alertlens_web.py
# Open http://127.0.0.1:8766 in your browser
# Click "Load Sample" -> "Analyze Alert"
```

The local Web UI runs on 127.0.0.1 only; alert text never leaves your machine.

## Quick start - CLI (Python)

```bash
# 1. Try the built-in synthetic sample
python3 alertlens.py --sample

# 2. Analyse an alert file
python3 alertlens.py samples/sample_alert.txt

# 3. Paste mode - paste alert text, then Ctrl-D
python3 alertlens.py --paste

# 4. Direct text
python3 alertlens.py --text "Event ID 4625 from 185.220.101.47, powershell -enc AAAA"
```

Reports land in `output/alert-<timestamp>/`. Open `report.html` in your
browser; paste `ticket.txt` into your ticket.

## API Enrichment (live reputation)

The live website enriches IOCs automatically through a small Cloudflare
Worker backend, because GitHub Pages is static and API keys can never live
in website code. Keys are stored as Worker **secrets**, never in this repo.
To run your own backend, deploy the free Worker in
[`worker/`](worker/README.md), add your API keys there as secrets, then set
the Worker URL in the website. Only IOCs are sent to the backend - never
alert text.

## Optional: API enrichment (CLI)

```bash
cp .env.example .env   # add YOUR keys, never share/commit .env
python3 alertlens.py samples/sample_alert.txt --enrich
```

Supported keys: `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `URLSCAN_API_KEY`, `GREYNOISE_API_KEY`, `MALWAREBAZAAR_API_KEY`, `NVD_API_KEY`.
Enrichment sends IOCs (public IPs / hashes) to those services - that is why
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

- urlscan live dashboard (coming soon)
- Phishing email header analysis (SPF/DKIM/DMARC, Received chain)
- Windows Event Log / CSV / JSON log import
- Bulk IOC checks and saved cases

## Support AlertLens

If AlertLens saves you triage time, you can support development:

- **PayPal:** [Donate](https://www.paypal.com/donate/?business=bhargavkalla1%40gmail.com&currency_code=USD) (bhargavkalla1@gmail.com)
- **Buy Me a Coffee:** [buymeacoffee.com/mralexander](https://buymeacoffee.com/mralexander)

## License

MIT - see [LICENSE](LICENSE).
