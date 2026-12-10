"""Exit 1 unless a Sussus JSON report has a finding from the given check.

usage: expect_finding.py REPORT.json PLUGIN_ID
"""

import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
found = [f for f in report.get("findings") or [] if f.get("plugin_id") == sys.argv[2]]
for finding in found:
    print(f"{finding['plugin_id']}: {finding['title']}")  # noqa: T201
if not found:
    print(f"no {sys.argv[2]} finding", file=sys.stderr)  # noqa: T201
sys.exit(0 if found else 1)
