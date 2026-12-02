"""Print a lab engagement file whose time window is open right now.

Usage:
    python lab/make_engagement.py > lab/work/engagement.yaml
    python lab/make_engagement.py --id LAB-TLS --include 172.28.0.40-172.28.0.49 \\
        > lab/work/engagement-tls.yaml

A real engagement has a window agreed with the client. The lab generates a
short one at run time so that no long-lived "always open" file exists. A
narrow --include keeps a check family's recording scan fast; its own --id
gives it its own audit log, so several families can scan at the same time.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta

DEFAULT_INCLUDE = ["172.28.0.0/24", "fd00:28::10", "www.lab.test"]

TEMPLATE = """\
engagement:
  id: {id}
  client: Sussus Docker lab (own equipment)
  authorized_by:
    name: Lab owner
    role: Owner of the lab machine
    contact: lab@localhost
  agreement_ref: "Own lab: lab/README.md"
  operator_contact: lab@localhost
  window:
    start: "{start}"
    end: "{end}"

scope:
  include:
{include}
  exclude:
    - 172.28.0.1          # Docker bridge gateway (the host)
    - 172.28.0.99         # "excluded" canary
    - fd00:28::99
  allow_public: false

limits:
  global_rps: 50
  per_host_rps: 10
  per_host_concurrency: 2
  max_hosts_parallel: 10
  port_scan_pps: 500
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--id", default="LAB-LOCAL-001")
    parser.add_argument("--include", action="append", help="scope entry (repeatable)")
    args = parser.parse_args()
    now = datetime.now(UTC).replace(microsecond=0)
    entries = args.include or DEFAULT_INCLUDE
    print(  # noqa: T201
        TEMPLATE.format(
            id=args.id,
            start=(now - timedelta(minutes=5)).isoformat(),
            end=(now + timedelta(hours=4)).isoformat(),
            include="\n".join(f"    - {entry}" for entry in entries),
        ),
        end="",
    )


if __name__ == "__main__":
    main()
