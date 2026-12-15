# AlertLens — Proof of Concept

AlertLens v1.1.0, run on the built-in **synthetic** sample alert (no real
company data). Verified 15 Dec 2026.

## Steps

**Live website (no install):** https://mralexander0007.github.io/AlertLens/ → Load Sample → Analyze Alert → Critical 90/100 (same result, verified JS parity with Python).

```bash
# CLI
python3 alertlens.py --sample

# Or Web UI (Python + HTML/CSS/JavaScript, local only)
python3 alertlens_web.py
# Open http://127.0.0.1:8766 -> Load Sample -> Analyze Alert
```

## Real output

```text
================================================================
  AlertLens v1.1.0  -  SOC Alert Triage
================================================================
  Verdict : Critical  (score 90/100)
  IOCs    : 8   Findings: 3
    [T1059.001] Encoded / obfuscated PowerShell (+22)
    [T1110] Brute force / password spraying (+18)
    [T1566] Phishing indicators (+16)

  Why this score:
    +22  Encoded / obfuscated PowerShell (T1059.001)
    +18  Brute force / password spraying (T1110)
    +16  Phishing indicators (T1566)
    +5  1 public IP(s) to investigate
    +8  1 file hash(es) present
    +5  1 URL(s) present
    +6  2 domain(s) present
    +10  1 CVE(s) referenced

  Reports saved to: output/alert-<timestamp>/
    report.html  (open in browser - clickable reputation links)
    ticket.txt   (copy-paste into your SOC ticket)
    report.md    result.json
```

## IOCs extracted (defanged for safe sharing)

| Type | IOC |
|---|---|
| IP (public) | `185[.]220[.]101[.]47` |
| IP (private) | `10[.]10[.]5[.]21` |
| Domain | `evil-update[.]example[.]com` |
| Domain | `secure-login-verify[.]example[.]com` |
| URL | `hxxp://evil-update[.]example[.]com/payload[.]exe` |
| Email | `alerts[@]secure-login-verify[.]example[.]com` |
| SHA256 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| CVE | `CVE-2024-3094` |

## What the analyst gets next

`ticket.txt` already contains the summary, score breakdown, defanged IOCs
and recommended next steps (decode the command, check for a successful
login after the failures, pull the phishing email, hunt the same IOCs in
SIEM/EDR/proxy/DNS). The analyst confirms true/false positive — AlertLens
is a triage aid, not a verdict machine.

Privacy: zero network calls by default. API enrichment (VirusTotal /
AbuseIPDB / Shodan) runs only with `--enrich` and your own keys in a local
`.env`.
