"""Entry point for the packaged desktop app."""
import os
import sys

from streamlit.web import cli

import EDR_app  # noqa: F401  (makes PyInstaller bundle what the app imports)

script = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "EDR_app.py")

if "--selftest" in sys.argv:
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_file(script, default_timeout=120).run()
    app.sidebar.radio[0].set_value("Scan my live machine").run()
    # ascii(): the Windows console cannot print the risk emoji
    print(ascii([(m.label, m.value) for m in app.metric]), [w.value for w in app.warning], [e.message for e in app.exception])
    sys.exit(bool(app.exception) or len(app.metric) != 4)

sys.argv = ["streamlit", "run", script, "--global.developmentMode=false", "--server.address=localhost",
            "--server.showEmailPrompt=false", "--browser.gatherUsageStats=false", "--theme.base=dark", *sys.argv[1:]]
sys.exit(cli.main())
