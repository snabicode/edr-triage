# EDR Endpoint Triage

A dark mode Streamlit app that triages the processes on a host and maps detections to MITRE ATT&CK.

- **Simulated attack:** fake Windows host where Word spawns PowerShell, which connects to a suspicious IP.
- **Live scan:** reads this machine with psutil (run as admin/root for full detail).
- KPI cards, process tree or sunburst, flagged process table, Markdown report download.

![Simulated attack](screenshot.png)

## Detection rules

| What is flagged | Rating | MITRE ATT&CK |
|---|---|---|
| Office app starts a shell or built-in tool (PowerShell, cmd, rundll32, ...) | High | T1204.002 plus the tool's ID |
| Encoded PowerShell command | High | T1027 |
| Built-in tool with risky text (download, hidden window, script URL, ...) or a Temp/AppData file | Medium | T1047, T1053.005, T1059, T1105, T1197, T1218 |
| Program running from Temp or AppData | Medium | T1036 |
| Built-in tool or flagged program that also connects to the internet (a program that is only flagged for AppData stays Medium) | High | adds T1071 |

Built-in tools watched: powershell, pwsh, cmd, wscript, cscript, mshta, rundll32, regsvr32, certutil, bitsadmin, wmic, schtasks.

Host risk: **CRITICAL** is a High finding with an internet connection, then **HIGH**, **MEDIUM** and **LOW** (nothing found).

## Download (Windows)

[Download EDR-Triage.exe](https://github.com/snabicode/edr-triage/releases/latest/download/EDR-Triage.exe) and double-click it.
A black window opens, then the app appears in your browser. Close the black window to quit.
The app is not code-signed, so Windows may warn you ("More info", then "Run anyway").
Right-click and "Run as administrator" to see more during a live scan.

## Run from source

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

These are simple heuristics for first-pass triage, not a real EDR. Legitimate apps in AppData get flagged (Medium),
and a LOW result does not prove a host is clean.
The detection rules are made for Windows, so a live scan on Mac or Linux misses most attacks.
The live scan and report include command lines, which can
contain passwords or tokens, so review them before sharing. The scan reads the machine running Streamlit,
so keep it local: `streamlit run EDR_app.py --server.address localhost`.
