# EDR Endpoint Triage

A dark mode Streamlit app that triages the processes on a host and maps detections to MITRE ATT&CK.

- **Simulated attack:** fake Windows host where Word spawns PowerShell, which connects to a suspicious IP.
- **Live scan:** reads this machine with psutil (run as admin/root for full detail).
- KPI cards, process tree or sunburst, flagged process table, Markdown report download.

![Simulated attack](screenshot.png)

## Run

```bash
pip install -r requirements.txt
```

```bash
streamlit run EDR_app.py
```

## Test

```bash
python test_app.py
```

## Limits

These are simple heuristics for first-pass triage, not a real EDR. Legitimate apps in AppData get flagged,
and a LOW result does not prove a host is clean.
The detection rules are made for Windows, so a live scan on Mac or Linux misses most attacks. The live scan and report include command lines, which can
contain passwords or tokens, so review them before sharing. The scan reads the machine running Streamlit,
so keep it local: `streamlit run EDR_app.py --server.address localhost`.
