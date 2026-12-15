#!/usr/bin/env python3
"""
AlertLens - SOC Alert Triage Tool
Created by Alexander

Paste any SOC alert / log / email / ticket text and get, in seconds:
  * every IOC extracted (IP, domain, URL, email, hash, CVE) - defanged
  * suspicious-activity findings mapped to MITRE ATT&CK
  * an explainable risk score (every point has a reason)
  * reputation-check links, optional API enrichment (opt-in only)
  * a ready-to-paste SOC ticket report + HTML / Markdown / JSON reports

Stdlib only. Python 3.10+. No pip install needed.
Privacy: by default AlertLens makes ZERO network calls. API enrichment
runs only when you pass --enrich, because that sends IOCs to third
parties (VirusTotal / AbuseIPDB / Shodan). Never paste real company
secrets or customer data into any tool you do not control.
"""

import argparse
import html
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

VERSION = "1.3.0"

# ---------------------------------------------------------------- refang/defang

_REFANG = [
    (r"hxxps", "https"),
    (r"hxxp", "http"),
    (r"\[\.\]", "."),
    (r"\(\.\)", "."),
    (r"\{\.\}", "."),
    (r"\[dot\]", "."),
    (r"\(dot\)", "."),
    (r"\s+dot\s+", "."),
    (r"\[:\]", ":"),
    (r"\[@\]", "@"),
    (r"\s*\[at\]\s*", "@"),
    (r"\s*\(at\)\s*", "@"),
]


def refang(text: str) -> str:
    """Turn defanged text (hxxp://evil[.]com) back into normal text."""
    out = text
    for pattern, repl in _REFANG:
        out = re.sub(pattern, repl, out, flags=re.IGNORECASE)
    return out


def defang(value: str) -> str:
    """Make an IOC safe to share: http -> hxxp, . -> [.], @ -> [@]."""
    out = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    out = out.replace("@", "[@]")
    out = out.replace(".", "[.]")
    return out


# ---------------------------------------------------------------- IOC extraction

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|in|co|info|biz|xyz|top|site|online|club|live|"
    r"app|dev|ai|me|tv|cc|ru|cn|su|tk|ml|ga|cf|gq|pw|zip|mov|"
    r"gov|edu|mil|int|uk|de|fr|nl|au|ca|jp|kr|sg|ae|sa|qa|br|za)\b",
    re.IGNORECASE,
)
_HASH = re.compile(r"\b(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# File names / versions that look like domains but are not.
_DOMAIN_NOISE = re.compile(
    r"\.(exe|dll|ps1|bat|cmd|vbs|js|jar|msi|log|txt|csv|json|xml|tmp|dat|sys|ini|cfg)$",
    re.IGNORECASE,
)


def _hash_type(value: str) -> str:
    return {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}[len(value)]


def _ip_scope(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return "reserved"
    return "public"


def extract_iocs(text: str) -> dict:
    """Extract and de-duplicate IOCs from (refanged) alert text."""
    urls = []
    for m in _URL.findall(text):
        url = m.rstrip(".,;:!?")
        if url not in urls:
            urls.append(url)

    emails = []
    for m in _EMAIL.findall(text):
        if m.lower() not in [e.lower() for e in emails]:
            emails.append(m)

    ips = []
    for m in _IPV4.findall(text):
        if _ip_scope(m) == "invalid":
            continue
        if m not in [i["value"] for i in ips]:
            ips.append({"value": m, "scope": _ip_scope(m)})

    # Domains that are already part of a URL/email are still useful IOCs,
    # so keep them, but drop file-name lookalikes.
    domains = []
    for m in _DOMAIN.findall(text):
        d = m.lower().rstrip(".")
        if _DOMAIN_NOISE.search(d):
            continue
        if d not in domains:
            domains.append(d)

    hashes = []
    for m in _HASH.findall(text):
        v = m.lower()
        if v not in [h["value"] for h in hashes]:
            hashes.append({"value": v, "type": _hash_type(v)})

    cves = []
    for m in _CVE.findall(text):
        c = m.upper()
        if c not in cves:
            cves.append(c)

    return {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "emails": emails,
        "hashes": hashes,
        "cves": cves,
    }


def ioc_count(iocs: dict) -> int:
    return sum(len(v) for v in iocs.values())


# ---------------------------------------------------------------- findings
# (id, title, regex, MITRE id, MITRE name, weight, recommended action)
_PATTERNS = [
    ("brute-force", "Brute force / password spraying",
     r"brute[\s-]?force|password spray|multiple failed login|failed logon|event ?id[:\s]*4625|account lockout|event ?id[:\s]*4740",
     "T1110", "Brute Force", 18,
     "Check if any login succeeded after the failures; force password reset + MFA review for targeted accounts."),
    ("powershell-encoded", "Encoded / obfuscated PowerShell",
     r"powershell[^\n]*(-enc\b|-encodedcommand|frombase64string|invoke-expression|\biex\b|downloadstring|hidden)",
     "T1059.001", "PowerShell", 22,
     "Decode the command, identify the parent process and user, isolate host if execution is confirmed."),
    ("credential-dumping", "Credential dumping tooling",
     r"mimikatz|sekurlsa|lsass.*dump|procdump.*lsass|ntds\.dit|credential dumping|dcsync",
     "T1003", "OS Credential Dumping", 30,
     "Treat as critical: isolate host, reset exposed credentials (incl. krbtgt twice if domain creds involved)."),
    ("ransomware", "Ransomware indicators",
     r"ransomware|ransom note|files? encrypted|your files have been encrypted|\.locked\b|shadow copies? delet|vssadmin delete shadows",
     "T1486", "Data Encrypted for Impact", 32,
     "Isolate affected hosts immediately, preserve evidence, start IR + backup-recovery plan; do not pay without leadership/legal."),
    ("phishing", "Phishing indicators",
     r"phishing|spoofed sender|spf fail|dkim fail|dmarc fail|malicious attachment|credential harvest|fake login page",
     "T1566", "Phishing", 16,
     "Pull the email from all mailboxes, block sender/domain/URL, check who clicked or entered credentials."),
    ("port-scan", "Port / vulnerability scanning",
     r"port scan|nmap|masscan|vulnerability scan|reconnaissance scan|syn scan",
     "T1046", "Network Service Discovery", 10,
     "Confirm source is not an authorised scanner; block external source at perimeter if unauthorised."),
    ("c2-beacon", "Possible C2 beaconing",
     r"beaconing|command and control|\bc2\b| Cobalt Strike|sliver|meterpreter|reverse shell|bind shell",
     "T1071", "Application Layer Protocol (C2)", 26,
     "Isolate host, capture destination IOCs, hunt for the same destinations across the estate."),
    ("exfiltration", "Possible data exfiltration",
     r"exfiltrat|data staging|large upload|unusual outbound|dns tunnel|icmp tunnel|mega\.nz|file transfer to external",
     "T1048", "Exfiltration Over Alternative Protocol", 24,
     "Quantify data volume/destination, preserve proxy/firewall logs, escalate to IR + DLP/legal if sensitive data."),
    ("persistence", "Persistence mechanism",
     r"run key|currentversion\\run|schtasks.*/create|scheduled task created|new service installed|event ?id[:\s]*7045|startup folder|registry run",
     "T1547.001", "Registry Run Keys / Startup Folder", 16,
     "Verify the task/service/key is authorised; remove persistence and hunt for the dropper."),
    ("lateral-movement", "Lateral movement",
     r"psexec|pass-the-hash|pass the ticket|wmic.*process call|smb lateral|remote service creation|admin\$",
     "T1021.002", "SMB/Windows Admin Shares", 22,
     "Map source -> destination hosts and account used; reset that account, hunt both hosts."),
    ("discovery", "Host / account discovery commands",
     r"\bwhoami\b|net user|net group|nltest|systeminfo|ipconfig /all|quser|net localgroup",
     "T1033", "System Owner/User Discovery", 8,
     "Correlate with the process/user; discovery alone is low severity but often precedes escalation."),
    ("defense-evasion", "Defence evasion / security tool tampering",
     r"disable.*defender|set-mppreference|tamper protection|stop.*antivirus|amsi bypass|event log cleared|event ?id[:\s]*1102|wevtutil cl",
     "T1562.001", "Impair Defenses: Disable or Modify Tools", 24,
     "Treat as high: identify who/what disabled protection, re-enable, hunt for activity during the blind window."),
    ("lolbin-download", "LOLBin download / execution",
     r"certutil.*-urlcache|bitsadmin.*/transfer|mshta.*http|rundll32.*http|regsvr32.*/i:http|curl.*-o\s|wget\s+http",
     "T1105", "Ingress Tool Transfer", 18,
     "Identify downloaded file hash + destination, block URL, scan host for the payload."),
    ("privilege-escalation", "Privilege escalation indicators",
     r"privilege escalation|added to administrators|event ?id[:\s]*4732|token impersonation|uac bypass|sudo.*root|seimpersonate",
     "T1068", "Exploitation for Privilege Escalation", 20,
     "Verify the change was approved; remove unauthorised admin membership and review the account."),
    ("malware", "Malware detection",
     r"malware detected|trojan|backdoor|rootkit|keylogger|stealer|rat detected|virus detected|quarantined",
     "T1204", "User Execution", 20,
     "Confirm quarantine/removal, get file hash, hunt hash + C2 across estate, check patient zero."),
    ("impossible-travel", "Impossible travel / anomalous sign-in",
     r"impossible travel|anomalous sign-?in|risky sign-?in|unfamiliar sign-?in|token replay|mfa fatigue|push bombing",
     "T1078", "Valid Accounts", 18,
     "Revoke sessions, force password reset + MFA re-registration, review mailbox rules and recent actions."),
    ("suspicious-dns", "Suspicious DNS activity",
     r"dns tunneling|dga domain|newly registered domain|dns query.*(txt|null) record|high volume dns",
     "T1071.004", "DNS (C2)", 16,
     "Block domain at DNS/proxy, identify querying hosts, hunt for payloads."),
    ("exploit-attempt", "Exploitation attempt",
     r"exploit attempt|sql injection|\bsqli\b|cross-site scripting|\bxss\b|remote code execution|\brce\b|path traversal|command injection|log4shell",
     "T1190", "Exploit Public-Facing Application", 20,
     "Check if the attempt succeeded (response codes, errors, new files/processes); patch + WAF rule."),
]


def find_findings(text: str) -> list:
    findings = []
    for fid, title, pattern, mitre_id, mitre_name, weight, action in _PATTERNS:
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            # Short evidence snippet around the match.
            start = max(0, m.start() - 60)
            end = min(len(text), m.end() + 60)
            evidence = " ".join(text[start:end].split())
            findings.append({
                "id": fid,
                "title": title,
                "mitre_id": mitre_id,
                "mitre_name": mitre_name,
                "weight": weight,
                "evidence": evidence,
                "action": action,
            })
    findings.sort(key=lambda f: -f["weight"])
    return findings


def score_alert(iocs: dict, findings: list) -> dict:
    """Explainable score: every point is listed with its reason."""
    breakdown = []
    total = 0

    for f in findings:
        total += f["weight"]
        breakdown.append(f"+{f['weight']}  {f['title']} ({f['mitre_id']})")

    public_ips = [i for i in iocs["ips"] if i["scope"] == "public"]
    if public_ips:
        pts = min(15, 5 * len(public_ips))
        total += pts
        breakdown.append(f"+{pts}  {len(public_ips)} public IP(s) to investigate")

    if iocs["hashes"]:
        pts = min(16, 8 * len(iocs["hashes"]))
        total += pts
        breakdown.append(f"+{pts}  {len(iocs['hashes'])} file hash(es) present")

    if iocs["urls"]:
        pts = min(10, 5 * len(iocs["urls"]))
        total += pts
        breakdown.append(f"+{pts}  {len(iocs['urls'])} URL(s) present")

    if iocs["domains"]:
        pts = min(9, 3 * len(iocs["domains"]))
        total += pts
        breakdown.append(f"+{pts}  {len(iocs['domains'])} domain(s) present")

    if iocs["cves"]:
        pts = min(20, 10 * len(iocs["cves"]))
        total += pts
        breakdown.append(f"+{pts}  {len(iocs['cves'])} CVE(s) referenced")

    total = min(100, total)
    if total >= 75:
        verdict = "Critical"
    elif total >= 50:
        verdict = "High"
    elif total >= 25:
        verdict = "Medium"
    elif total >= 10:
        verdict = "Low"
    else:
        verdict = "Informational"

    return {"score": total, "verdict": verdict, "breakdown": breakdown}


def recommended_next_steps(findings: list, iocs: dict) -> list:
    steps = []
    for f in findings:
        if f["action"] not in steps:
            steps.append(f["action"])
    if ioc_count(iocs):
        steps.append("Check every IOC reputation (links in report) and hunt the same IOCs across SIEM/EDR/proxy/DNS logs.")
    steps.append("Confirm true positive vs false positive with asset owner / user before closing the ticket.")
    steps.append("Document timeline, scope (hosts/users affected) and containment actions in the ticket.")
    return steps


# ---------------------------------------------------------------- reputation

def reputation_links(kind: str, value: str) -> list:
    q = urllib.parse.quote(value, safe="")
    if kind == "ip":
        return [
            ("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{q}"),
            ("AbuseIPDB", f"https://www.abuseipdb.com/check/{q}"),
            ("Shodan", f"https://www.shodan.io/host/{q}"),
            ("GreyNoise", f"https://viz.greynoise.io/ip/{q}"),
        ]
    if kind == "domain":
        return [
            ("VirusTotal", f"https://www.virustotal.com/gui/domain/{q}"),
            ("urlscan", f"https://urlscan.io/search/#{q}"),
            ("Shodan", f"https://www.shodan.io/search?query={q}"),
        ]
    if kind == "url":
        return [
            ("VirusTotal", f"https://www.virustotal.com/gui/search/{q}"),
            ("urlscan", f"https://urlscan.io/search/#{q}"),
        ]
    if kind == "hash":
        return [
            ("VirusTotal", f"https://www.virustotal.com/gui/file/{q}"),
            ("MalwareBazaar", f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{q}"),
        ]
    if kind == "cve":
        return [
            ("NVD", f"https://nvd.nist.gov/vuln/detail/{q}"),
            ("CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
        ]
    if kind == "email":
        return [("VirusTotal search", f"https://www.virustotal.com/gui/search/{q}")]
    return []


def load_env() -> dict:
    """Read API keys from environment or a local .env (never printed)."""
    env = dict(os.environ)
    for candidate in (Path.cwd() / ".env", Path(__file__).resolve().parent / ".env"):
        try:
            if candidate.is_file():
                for line in candidate.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        env.setdefault(k.strip(), v.strip().strip('"').strip("'"))
        except OSError:
            pass
    return env


def _get_json(url: str, headers: dict = None, timeout: int = 12):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": f"AlertLens/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def enrich(iocs: dict, env: dict) -> list:
    """Optional API enrichment. Only called with --enrich (opt-in).

    Returns human-readable result lines. Errors are reported, never fatal.
    Keys are used in request headers/params only and never stored in reports.
    """
    results = []
    vt_key = env.get("VIRUSTOTAL_API_KEY", "")
    abuse_key = env.get("ABUSEIPDB_API_KEY", "")
    shodan_key = env.get("SHODAN_API_KEY", "")
    urlscan_key = env.get("URLSCAN_API_KEY", "")
    greynoise_key = env.get("GREYNOISE_API_KEY", "")
    bazaar_key = env.get("MALWAREBAZAAR_API_KEY", "")
    nvd_key = env.get("NVD_API_KEY", "")

    if not (vt_key or abuse_key or shodan_key or urlscan_key or greynoise_key
            or bazaar_key) and not iocs["cves"]:
        return ["Enrichment requested but no API keys found. Add VIRUSTOTAL_API_KEY / "
                "ABUSEIPDB_API_KEY / SHODAN_API_KEY / URLSCAN_API_KEY / "
                "GREYNOISE_API_KEY to a local .env (see .env.example)."]

    public_ips = [i["value"] for i in iocs["ips"] if i["scope"] == "public"][:5]

    for ip in public_ips:
        if abuse_key:
            try:
                data = _get_json(
                    "https://api.abuseipdb.com/api/v2/check?ipAddress="
                    + urllib.parse.quote(ip) + "&maxAgeInDays=90",
                    {"Key": abuse_key, "Accept": "application/json",
                     "User-Agent": f"AlertLens/{VERSION}"})
                d = data.get("data", {})
                results.append(
                    f"AbuseIPDB {defang(ip)}: abuse confidence {d.get('abuseConfidenceScore')}% , "
                    f"{d.get('totalReports')} reports, country {d.get('countryCode')}, ISP {d.get('isp')}")
            except Exception as exc:  # noqa: BLE001 - report, don't crash triage
                results.append(f"AbuseIPDB {defang(ip)}: lookup failed ({type(exc).__name__})")
        if vt_key:
            try:
                data = _get_json(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                                 {"x-apikey": vt_key, "User-Agent": f"AlertLens/{VERSION}"})
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                results.append(
                    f"VirusTotal {defang(ip)}: malicious {stats.get('malicious', 0)}, "
                    f"suspicious {stats.get('suspicious', 0)}, harmless {stats.get('harmless', 0)}")
            except Exception as exc:  # noqa: BLE001
                results.append(f"VirusTotal {defang(ip)}: lookup failed ({type(exc).__name__})")
        if shodan_key:
            try:
                data = _get_json(
                    f"https://api.shodan.io/shodan/host/{ip}?key={urllib.parse.quote(shodan_key)}")
                ports = ", ".join(str(p) for p in data.get("ports", [])[:15]) or "none listed"
                results.append(
                    f"Shodan {defang(ip)}: org {data.get('org')}, country {data.get('country_name')}, "
                    f"open ports: {ports}")
            except Exception as exc:  # noqa: BLE001
                results.append(f"Shodan {defang(ip)}: lookup failed ({type(exc).__name__})")
        if greynoise_key:
            try:
                data = _get_json(f"https://api.greynoise.io/v3/community/{ip}",
                                 {"key": greynoise_key, "Accept": "application/json",
                                  "User-Agent": f"AlertLens/{VERSION}"})
                if data.get("noise"):
                    results.append(
                        f"GreyNoise {defang(ip)}: internet scanner/noise, "
                        f"classification {data.get('classification')}, name {data.get('name')}")
                else:
                    results.append(f"GreyNoise {defang(ip)}: not seen as scanner noise")
            except Exception as exc:  # noqa: BLE001
                results.append(f"GreyNoise {defang(ip)}: lookup failed ({type(exc).__name__})")

    if vt_key:
        for h in iocs["hashes"][:5]:
            try:
                data = _get_json(f"https://www.virustotal.com/api/v3/files/{h['value']}",
                                 {"x-apikey": vt_key, "User-Agent": f"AlertLens/{VERSION}"})
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                results.append(
                    f"VirusTotal {h['type']} {h['value'][:16]}...: malicious "
                    f"{stats.get('malicious', 0)}, suspicious {stats.get('suspicious', 0)}, "
                    f"name {attrs.get('meaningful_name', 'unknown')}")
            except urllib.error.HTTPError as exc:
                note = "not found in VirusTotal" if exc.code == 404 else f"HTTP {exc.code}"
                results.append(f"VirusTotal {h['type']} {h['value'][:16]}...: {note}")
            except Exception as exc:  # noqa: BLE001
                results.append(f"VirusTotal hash lookup failed ({type(exc).__name__})")

    for domain in iocs["domains"][:5]:
        if vt_key:
            try:
                data = _get_json(
                    "https://www.virustotal.com/api/v3/domains/" + urllib.parse.quote(domain),
                    {"x-apikey": vt_key, "User-Agent": f"AlertLens/{VERSION}"})
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                results.append(
                    f"VirusTotal {defang(domain)}: malicious {stats.get('malicious', 0)}, "
                    f"suspicious {stats.get('suspicious', 0)}, harmless {stats.get('harmless', 0)}")
            except Exception as exc:  # noqa: BLE001
                results.append(f"VirusTotal {defang(domain)}: lookup failed ({type(exc).__name__})")
        if urlscan_key:
            try:
                q = urllib.parse.quote("domain:" + domain)
                data = _get_json(f"https://urlscan.io/api/v1/search/?q={q}&size=5",
                                 {"API-Key": urlscan_key, "User-Agent": f"AlertLens/{VERSION}"})
                results.append(f"urlscan {defang(domain)}: {data.get('total', 0)} scan(s) found")
            except Exception as exc:  # noqa: BLE001
                results.append(f"urlscan {defang(domain)}: lookup failed ({type(exc).__name__})")

    if bazaar_key:
        for h in iocs["hashes"][:5]:
            try:
                body = urllib.parse.urlencode(
                    {"query": "get_info", "hash": h["value"]}).encode()
                req = urllib.request.Request(
                    "https://mb-api.abuse.ch/api/v1/", data=body,
                    headers={"Auth-Key": bazaar_key, "User-Agent": f"AlertLens/{VERSION}"})
                with urllib.request.urlopen(req, timeout=12) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if data.get("query_status") == "ok" and data.get("data"):
                    d = data["data"][0]
                    results.append(
                        f"MalwareBazaar {h['value'][:16]}...: known malware sample, "
                        f"signature {d.get('signature')}, first seen {d.get('first_seen')}")
                else:
                    results.append(f"MalwareBazaar {h['value'][:16]}...: not found")
            except Exception as exc:  # noqa: BLE001
                results.append(f"MalwareBazaar lookup failed ({type(exc).__name__})")

    for cve in iocs["cves"][:5]:
        try:
            headers = {"User-Agent": f"AlertLens/{VERSION}"}
            if nvd_key:
                headers["apiKey"] = nvd_key
            data = _get_json(
                "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
                + urllib.parse.quote(cve), headers)
            vulns = data.get("vulnerabilities") or []
            if vulns:
                item = vulns[0].get("cve", {})
                metrics = item.get("metrics", {})
                cvss = {}
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if metrics.get(key):
                        cvss = metrics[key][0].get("cvssData", {})
                        break
                desc = (item.get("descriptions") or [{}])[0].get("value", "")[:140]
                results.append(
                    f"NVD {cve}: CVSS {cvss.get('baseScore')} "
                    f"({cvss.get('baseSeverity')}) - {desc}")
            else:
                results.append(f"NVD {cve}: not found")
        except Exception as exc:  # noqa: BLE001
            results.append(f"NVD {cve}: lookup failed ({type(exc).__name__})")

    return results or ["No public IPs, domains, hashes or CVEs available to enrich."]


# ---------------------------------------------------------------- analysis

def analyze(text: str, enrich_api: bool = False) -> dict:
    clean = refang(text)
    iocs = extract_iocs(clean)
    findings = find_findings(clean)
    scoring = score_alert(iocs, findings)
    result = {
        "tool": "AlertLens",
        "version": VERSION,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "verdict": scoring["verdict"],
        "score": scoring["score"],
        "score_breakdown": scoring["breakdown"],
        "iocs": iocs,
        "ioc_count": ioc_count(iocs),
        "findings": findings,
        "next_steps": recommended_next_steps(findings, iocs),
        "enrichment": enrich(iocs, load_env()) if enrich_api else [],
        "note": "Automated triage aid only. Analyst must confirm true/false positive before action.",
    }
    return result


def _ioc_lines_md(iocs: dict) -> list:
    lines = []
    for ip in iocs["ips"]:
        links = " · ".join(f"[{n}]({u})" for n, u in reputation_links("ip", ip["value"]))
        lines.append(f"- IP `{defang(ip['value'])}` ({ip['scope']}) — {links}")
    for d in iocs["domains"]:
        links = " · ".join(f"[{n}]({u})" for n, u in reputation_links("domain", d))
        lines.append(f"- Domain `{defang(d)}` — {links}")
    for u in iocs["urls"]:
        links = " · ".join(f"[{n}]({x})" for n, x in reputation_links("url", u))
        lines.append(f"- URL `{defang(u)}` — {links}")
    for e in iocs["emails"]:
        lines.append(f"- Email `{defang(e)}`")
    for h in iocs["hashes"]:
        links = " · ".join(f"[{n}]({u})" for n, u in reputation_links("hash", h["value"]))
        lines.append(f"- {h['type']} `{h['value']}` — {links}")
    for c in iocs["cves"]:
        links = " · ".join(f"[{n}]({u})" for n, u in reputation_links("cve", c))
        lines.append(f"- {c} — {links}")
    return lines or ["- No IOCs found in the supplied text."]


def ticket_report(a: dict) -> str:
    """Plain-text report ready to paste into a SOC ticket."""
    out = []
    out.append(f"AlertLens Triage - Verdict: {a['verdict']} (score {a['score']}/100)")
    out.append(f"Generated: {a['generated_at']}")
    out.append("")
    out.append("Summary:")
    if a["findings"]:
        out.append("  Detected: " + "; ".join(
            f"{f['title']} [{f['mitre_id']} {f['mitre_name']}]" for f in a["findings"]))
    else:
        out.append("  No known suspicious-activity pattern matched. Manual review still required.")
    out.append(f"  IOCs extracted: {a['ioc_count']}")
    out.append("")
    out.append("Score breakdown:")
    out += [f"  {b}" for b in a["score_breakdown"]] or ["  No scoring factors."]
    out.append("")
    out.append("IOCs (defanged):")
    for ip in a["iocs"]["ips"]:
        out.append(f"  IP {defang(ip['value'])} ({ip['scope']})")
    for d in a["iocs"]["domains"]:
        out.append(f"  Domain {defang(d)}")
    for u in a["iocs"]["urls"]:
        out.append(f"  URL {defang(u)}")
    for e in a["iocs"]["emails"]:
        out.append(f"  Email {defang(e)}")
    for h in a["iocs"]["hashes"]:
        out.append(f"  {h['type']} {h['value']}")
    for c in a["iocs"]["cves"]:
        out.append(f"  {c}")
    if a["enrichment"]:
        out.append("")
        out.append("Enrichment:")
        out += [f"  {r}" for r in a["enrichment"]]
    out.append("")
    out.append("Recommended next steps:")
    out += [f"  {i}. {s}" for i, s in enumerate(a["next_steps"], 1)]
    out.append("")
    out.append(a["note"])
    return "\n".join(out) + "\n"


def markdown_report(a: dict) -> str:
    lines = [
        "# AlertLens SOC Triage Report",
        "",
        f"**Verdict:** {a['verdict']}  |  **Score:** {a['score']}/100  |  "
        f"**IOCs:** {a['ioc_count']}  |  **Generated:** {a['generated_at']}",
        "",
        "## Findings (MITRE ATT&CK)",
        "",
    ]
    if a["findings"]:
        for f in a["findings"]:
            lines += [
                f"### {f['title']} — {f['mitre_id']} {f['mitre_name']}",
                f"- Weight: +{f['weight']}",
                f"- Evidence: `{f['evidence']}`",
                f"- Action: {f['action']}",
                "",
            ]
    else:
        lines += ["No known suspicious-activity pattern matched. Manual review still required.", ""]
    lines += ["## Score breakdown", ""]
    lines += [f"- {b}" for b in a["score_breakdown"]] or ["- No scoring factors."]
    lines += ["", "## IOCs (defanged, with reputation links)", ""]
    lines += _ioc_lines_md(a["iocs"])
    if a["enrichment"]:
        lines += ["", "## Enrichment", ""] + [f"- {r}" for r in a["enrichment"]]
    lines += ["", "## Recommended next steps", ""]
    lines += [f"{i}. {s}" for i, s in enumerate(a["next_steps"], 1)]
    lines += ["", "---", f"*{a['note']}*", "",
              "*Created by Alexander — AlertLens v" + VERSION + "*"]
    return "\n".join(lines) + "\n"


_VERDICT_COLORS = {
    "Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308",
    "Low": "#22c55e", "Informational": "#38bdf8",
}


def html_report(a: dict) -> str:
    esc = html.escape
    color = _VERDICT_COLORS.get(a["verdict"], "#38bdf8")

    finding_rows = "".join(
        f"<tr><td>{esc(f['title'])}</td><td>{esc(f['mitre_id'])} {esc(f['mitre_name'])}</td>"
        f"<td>+{f['weight']}</td><td><code>{esc(f['evidence'])}</code></td>"
        f"<td>{esc(f['action'])}</td></tr>"
        for f in a["findings"]
    ) or '<tr><td colspan="5">No known pattern matched. Manual review still required.</td></tr>'

    def ioc_rows():
        rows = []
        groups = [
            ("IP", [(f"{defang(i['value'])} ({i['scope']})", "ip", i["value"]) for i in a["iocs"]["ips"]]),
            ("Domain", [(defang(d), "domain", d) for d in a["iocs"]["domains"]]),
            ("URL", [(defang(u), "url", u) for u in a["iocs"]["urls"]]),
            ("Email", [(defang(e), "email", e) for e in a["iocs"]["emails"]]),
            ("Hash", [(f"{h['type']} {h['value']}", "hash", h["value"]) for h in a["iocs"]["hashes"]]),
            ("CVE", [(c, "cve", c) for c in a["iocs"]["cves"]]),
        ]
        for label, items in groups:
            for display, kind, raw in items:
                links = " · ".join(
                    f'<a href="{esc(u)}" target="_blank" rel="noopener">{esc(n)}</a>'
                    for n, u in reputation_links(kind, raw))
                rows.append(f"<tr><td>{label}</td><td><code>{esc(display)}</code></td><td>{links}</td></tr>")
        return "".join(rows) or '<tr><td colspan="3">No IOCs found.</td></tr>'

    breakdown = "".join(f"<li>{esc(b)}</li>" for b in a["score_breakdown"]) or "<li>No scoring factors.</li>"
    steps = "".join(f"<li>{esc(s)}</li>" for s in a["next_steps"])
    enrichment = ""
    if a["enrichment"]:
        enrichment = "<h2>Enrichment</h2><ul>" + "".join(
            f"<li>{esc(r)}</li>" for r in a["enrichment"]) + "</ul>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AlertLens Triage - {esc(a['verdict'])} {a['score']}/100</title>
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0b1220;color:#e5eefc;
margin:0;padding:24px;line-height:1.5}}
.wrap{{max-width:1080px;margin:auto}}
h1{{margin:0 0 4px}} h2{{color:#7dd3fc;margin-top:28px}}
.sub{{color:#94a3b8}}
.badge{{display:inline-block;background:{color};color:#0b1220;font-weight:700;
padding:6px 14px;border-radius:999px;font-size:18px}}
.card{{background:#111c33;border:1px solid #1e3a5f;border-radius:14px;padding:18px;margin-top:16px}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
th,td{{text-align:left;padding:8px;border-bottom:1px solid #1e3a5f;vertical-align:top}}
th{{color:#7dd3fc}} a{{color:#38bdf8}} code{{word-break:break-all;color:#a5f3fc}}
.bar{{height:14px;background:#1e293b;border-radius:999px;overflow:hidden;margin-top:10px}}
.bar>div{{height:100%;width:{a['score']}%;background:{color}}}
footer{{color:#64748b;margin-top:28px;font-size:13px}}
</style></head><body><div class="wrap">
<h1>AlertLens SOC Triage</h1>
<div class="sub">Generated {esc(a['generated_at'])} · {a['ioc_count']} IOCs · {len(a['findings'])} findings</div>
<div class="card"><span class="badge">{esc(a['verdict'])} · {a['score']}/100</span>
<div class="bar"><div></div></div>
<h2>Why this score</h2><ul>{breakdown}</ul></div>
<div class="card"><h2>Findings (MITRE ATT&amp;CK)</h2>
<table><tr><th>Finding</th><th>MITRE</th><th>Weight</th><th>Evidence</th><th>Action</th></tr>
{finding_rows}</table></div>
<div class="card"><h2>IOCs (defanged)</h2>
<table><tr><th>Type</th><th>Indicator</th><th>Reputation checks</th></tr>{ioc_rows()}</table></div>
{enrichment}
<div class="card"><h2>Recommended next steps</h2><ol>{steps}</ol></div>
<footer>{esc(a['note'])}<br>Created by Alexander · AlertLens v{VERSION}</footer>
</div></body></html>
"""


# ---------------------------------------------------------------- CLI

SAMPLE_ALERT = """\
[SIEM Alert] Multiple failed login attempts followed by success
Host: WS-FIN-042  User: j.doe  Source IP: 185.220.101.47
Event ID 4625 x 48 in 5 minutes, then Event ID 4624 success.
Process: powershell.exe -enc aQBmACgAbgBlAHcALQBPAGIAagBlAGMAdAApAC4A
Download: hxxp://evil-update[.]example[.]com/payload.exe
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Sender: alerts@secure-login-verify.example.com  SPF fail, DKIM fail
Reference: CVE-2024-3094
Internal jump host: 10.10.5.21
"""


def _read_input(args) -> str:
    if args.sample:
        return SAMPLE_ALERT
    if args.text:
        return args.text
    if args.file:
        return Path(args.file).read_text(encoding="utf-8", errors="replace")
    if args.paste or not sys.stdin.isatty():
        if sys.stdin.isatty():
            print("Paste the alert text, then press Ctrl-D (Ctrl-Z + Enter on Windows):")
        return sys.stdin.read()
    print("Paste the alert text, then press Ctrl-D (Ctrl-Z + Enter on Windows):")
    return sys.stdin.read()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="alertlens",
        description="AlertLens - paste a SOC alert, get IOCs, MITRE findings, "
                    "an explainable risk score and a ready ticket report.")
    parser.add_argument("file", nargs="?", help="alert/log text file to analyse")
    parser.add_argument("--text", help="alert text passed directly")
    parser.add_argument("--paste", action="store_true", help="read alert text from stdin (paste mode)")
    parser.add_argument("--sample", action="store_true", help="run the built-in synthetic sample alert")
    parser.add_argument("--out", help="output directory (default: output/alert-<timestamp>)")
    parser.add_argument("--enrich", action="store_true",
                        help="OPT-IN API enrichment (VirusTotal/AbuseIPDB/Shodan). "
                             "Sends IOCs to those services; keys from local .env")
    parser.add_argument("--json", action="store_true", help="also print JSON result to terminal")
    parser.add_argument("--version", action="version", version=f"AlertLens {VERSION}")
    args = parser.parse_args(argv)

    try:
        text = _read_input(args)
    except OSError as exc:
        print(f"Error reading input: {exc}", file=sys.stderr)
        return 2
    if not text.strip():
        print("No alert text received. Try: python3 alertlens.py --sample", file=sys.stderr)
        return 2

    result = analyze(text, enrich_api=args.enrich)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = Path(args.out) if args.out else Path("output") / f"alert-{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.html").write_text(html_report(result), encoding="utf-8")
    (out_dir / "report.md").write_text(markdown_report(result), encoding="utf-8")
    (out_dir / "ticket.txt").write_text(ticket_report(result), encoding="utf-8")
    (out_dir / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")

    print()
    print("=" * 64)
    print(f"  AlertLens v{VERSION}  -  SOC Alert Triage")
    print("=" * 64)
    print(f"  Verdict : {result['verdict']}  (score {result['score']}/100)")
    print(f"  IOCs    : {result['ioc_count']}   Findings: {len(result['findings'])}")
    for f in result["findings"]:
        print(f"    [{f['mitre_id']}] {f['title']} (+{f['weight']})")
    print()
    print("  Why this score:")
    for b in result["score_breakdown"] or ["No scoring factors."]:
        print(f"    {b}")
    if result["enrichment"]:
        print()
        print("  Enrichment:")
        for r in result["enrichment"]:
            print(f"    {r}")
    print()
    print(f"  Reports saved to: {out_dir}/")
    print("    report.html  (open in browser - clickable reputation links)")
    print("    ticket.txt   (copy-paste into your SOC ticket)")
    print("    report.md    result.json")
    print()
    print("  Note: triage aid only - analyst confirms true/false positive.")
    if args.json:
        print()
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
