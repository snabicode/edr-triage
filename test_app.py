from streamlit.testing.v1 import AppTest

from EDR_app import analyze, report, simulated, scan_live

snap = simulated()
findings, chains, external, risk = analyze(snap["procs"])
assert {f["process"] for f in findings} == {"powershell.exe", "certutil.exe", "updater.exe", "schtasks.exe"}
assert (chains, external, risk) == (4, 4, "CRITICAL")
assert "T1204.002" in report(snap, findings, chains, external, risk)
assert analyze(simulated()["procs"][:5])[3] == "LOW"
assert analyze(scan_live()["procs"])

app = AppTest.from_file("EDR_app.py", default_timeout=60).run()
assert not app.exception and app.metric[3].value.endswith("CRITICAL")
app.sidebar.radio[1].set_value("Sunburst").run()
assert not app.exception
app.sidebar.radio[0].set_value("Scan my live machine").run()
assert not app.exception
print("all checks passed")
