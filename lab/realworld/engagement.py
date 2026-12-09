"""Write an engagement for one SSH login target on 127.0.0.1 (the real-world check).

usage: engagement.py ID PORT HOST_KEY_PUB_FILE [--no-sudo]
"""

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

engagement_id, port, key_file = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3])
sudo = "--no-sudo" not in sys.argv
now = datetime.now(UTC).replace(microsecond=0)
host_key = " ".join(key_file.read_text(encoding="ascii").split()[:2])
print(  # noqa: T201
    f"""\
engagement:
  id: {engagement_id}
  client: Real-world check VM on a GitHub runner (own)
  authorized_by:
    name: Repository owner
    role: Owner
    contact: ci@localhost
  agreement_ref: "Own VM: docs/realworld-check.md"
  operator_contact: ci@localhost
  window:
    start: "{(now - timedelta(minutes=5)).isoformat()}"
    end: "{(now + timedelta(hours=4)).isoformat()}"

scope:
  include:
    - 127.0.0.1
  allow_public: false

limits:
  global_rps: 20
  per_host_rps: 5
  per_host_concurrency: 2
  max_hosts_parallel: 1

ssh:
  level: config
{"  sudo: true" if sudo else ""}
  targets:
    - hosts: ["127.0.0.1"]
      port: {port}
      user: sussus-scan
      credential: scan-key
      host_keys: ["{host_key}"]
""",
    end="",
)
