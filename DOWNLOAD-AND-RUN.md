# AlertLens — Download and Run (WSL / Linux)

No installation needed. Python 3.10+ only, no pip packages.

## 1. Unzip and enter the folder

```bash
cd ~
unzip alertlens.zip
cd alertlens
ls
```

You should see: `alertlens.py`, `README.md`, `samples/`, `tests/`.

## 2. Web UI (easiest)

```bash
python3 alertlens_web.py
```

Open **http://127.0.0.1:8766** in your browser → **Load Sample** →
**Analyze Alert**. Press Ctrl-C in terminal to stop.

## 3. Or run the CLI sample

```bash
python3 alertlens.py --sample
```

Expected: verdict **High/Critical**, IOC list, MITRE findings, and
`Reports saved to: output/alert-<timestamp>/`.

## 4. Open the HTML report

```bash
ls output/
# open the newest report.html in your Windows browser, e.g.:
explorer.exe output
```

Then double-click the folder → `report.html`.
`ticket.txt` in the same folder is ready to copy-paste into a ticket.

## 5. Triage your own alert

```bash
# paste mode
python3 alertlens.py --paste
# paste alert text, press Enter, then Ctrl-D

# or from a file
python3 alertlens.py my_alert.txt
```

## 6. Optional API enrichment

```bash
cp .env.example .env
nano .env        # add your VirusTotal / AbuseIPDB / Shodan keys
python3 alertlens.py --sample --enrich
```

Never share your `.env` or paste keys in chat.

## 7. Run tests (optional)

```bash
python3 -m unittest discover -s tests -v
```
