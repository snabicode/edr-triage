from unittest.mock import patch

import psutil
from streamlit.testing.v1 import AppTest

from EDR_app import analyze, report, simulated, scan_live

snap = simulated()
findings, chains, external, risk = analyze(snap["procs"])
assert {f["process"] for f in findings} == {"powershell.exe", "certutil.exe", "updater.exe", "schtasks.exe"}
assert (chains, external, risk) == (1, 4, "CRITICAL")
assert "T1204.002" in report(snap, findings, chains, external, risk)
assert analyze(simulated()["procs"][:5])[3] == "LOW"
assert analyze(scan_live()["procs"])


def rate(name, cmd="", path="", conns=(), parent="explorer.exe"):
    base = {"ppid": 0, "path": "", "cmd": "", "conns": []}
    procs = [{**base, "pid": 1, "name": parent, "start": 1},
             {"pid": 2, "ppid": 1, "name": name, "cmd": cmd, "path": path, "conns": list(conns), "start": 2}]
    return analyze(procs)[3]


web = [("8.8.8.8", 443)]
assert rate("Teams.exe", path=r"C:\Users\a\AppData\Local\Teams\Teams.exe", conns=web) == "MEDIUM"
assert rate("x.exe", path=r"C:\Users\a\AppData\Local\Temp\x.exe", conns=web) == "CRITICAL"
assert rate("grep", "grep -e ConnectionTimeoutError app.log") == "LOW"
assert rate("rundll32.exe", r"rundll32.exe C:\Users\a\AppData\Local\Temp\x.dll,Run") == "MEDIUM"
assert rate("wscript.exe", r"wscript.exe %APPDATA%\x.js") == "MEDIUM"
assert rate("mshta.exe", "mshta.exe javascript:close()") == "MEDIUM"
assert rate("wmic.exe", 'wmic process call create "calc.exe"') == "MEDIUM"
for flag in ("/enc", "-e", "-EncodedCommand"):
    assert rate("powershell.exe", f"powershell {flag} SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA") == "HIGH"
assert rate("rundll32.exe", "rundll32.exe", parent="winword.exe") == "HIGH"
assert rate("rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL") == "LOW"

app = AppTest.from_file("EDR_app.py", default_timeout=60).run()
assert not app.exception and app.metric[3].value.endswith("CRITICAL")
app.sidebar.radio[1].set_value("Sunburst").run()
assert not app.exception
app.sidebar.radio[0].set_value("Scan my live machine").run()
assert not app.exception
evil = "x\n```\n![a](http://evil.test/p.png)"
text = report(snap, [{**findings[0], "cmdline": evil}], 1, 0, "HIGH")
assert [n for n in text.splitlines() if n.startswith("```")] == ["```text", "```"]
assert not any(n.startswith("![") for n in text.splitlines())
assert snap["time"] in text

with patch("psutil.net_connections", side_effect=psutil.AccessDenied()), patch("sys.platform", "darwin"):
    blind = scan_live()
assert blind["no_net"] and "made for Windows" in blind["note"]
assert "External connections: n/a" in report(blind, *analyze(blind["procs"]))
print("all checks passed")
