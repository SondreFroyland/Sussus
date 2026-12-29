"""Print a lab engagement file whose time window is open right now.

Usage:
    python lab/make_engagement.py > lab/work/engagement.yaml
    python lab/make_engagement.py --id LAB-TLS --include 172.28.0.40-172.28.0.49 \\
        > lab/work/engagement-tls.yaml
    python lab/make_engagement.py --id LAB-SSH --include 172.28.0.180-172.28.0.188 \\
        --ssh inventory > lab/work/engagement-ssh.yaml

A real engagement has a window agreed with the client. The lab generates a
short one at run time so that no long-lived "always open" file exists. A
narrow --include keeps a check family's recording scan fast; its own --id
gives it its own audit log, so several families can scan at the same time.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from pathlib import Path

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
  global_rps: {global_rps}
  per_host_rps: 10
  per_host_concurrency: 2
  max_hosts_parallel: {max_hosts_parallel}
  port_scan_pps: {port_scan_pps}
"""

# How many hosts are scanned at a time. With ten, a scan of the whole lab mostly waited:
# for empty addresses, and for the few services that never answer Nmap's probes. A host
# sees the same request rate and concurrency in both, but its port sweep goes faster with
# "lab": port_scan_pps is shared by the hosts scanned at once. "normal" is what an
# engagement would use.
LIMITS = {
    "lab": {"global_rps": 400, "max_hosts_parallel": 64, "port_scan_pps": 5000},
    "normal": {"global_rps": 50, "max_hosts_parallel": 10, "port_scan_pps": 500},
}


KEYS = Path(__file__).with_name("sshauth") / "keys"
# The SSH login targets (compose.d/sshauth.yml): address, credential name, pinned host key.
# .184 is in scope but not listed; .185 is listed with a key it does not serve.
SSH_TARGETS = (
    ("172.28.0.180", "lab-key", "host_180_ed25519.pub"),
    ("172.28.0.181", "lab-password", "host_181_ed25519.pub"),
    ("172.28.0.182", "lab-key", "host_182_ed25519.pub"),
    ("172.28.0.183", "lab-key", "host_183_ed25519.pub"),
    ("172.28.0.185", "lab-key", "host_185_pinned_ed25519.pub"),
    ("172.28.0.186", "lab-key", "host_186_ed25519.pub"),
    ("172.28.0.187", "lab-key", "host_187_ed25519.pub"),
    ("172.28.0.188", "lab-key", "host_188_ed25519.pub"),
)


def ssh_section(level: str, sudo: bool = False, only: list[str] | None = None) -> str:
    """The engagement's ``ssh`` section: one entry per host, each with its own pin."""
    lines = ["", "ssh:", f"  level: {level}", *(["  sudo: true"] if sudo else []), "  targets:"]
    for address, credential, key in SSH_TARGETS:
        if only and address not in only:
            continue
        public = " ".join((KEYS / key).read_text(encoding="ascii").split()[:2])
        lines += [
            f'    - hosts: ["{address}"]',
            "      user: sussus-scan",
            f"      credential: {credential}",
            f'      host_keys: ["{public}"]',
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--id", default="LAB-LOCAL-001")
    parser.add_argument("--include", action="append", help="scope entry (repeatable)")
    parser.add_argument(
        "--limits", choices=tuple(LIMITS), default="lab", help="how many hosts at a time"
    )
    parser.add_argument(
        "--ssh", choices=("inventory", "config"), help="add the sshauth targets at this level"
    )
    parser.add_argument(
        "--ssh-sudo",
        action="store_true",
        help="with --ssh config: also ssh.sudo (docs/ssh-sudo.md)",
    )
    parser.add_argument(
        "--ssh-only", action="append", help="with --ssh: list only this target (repeatable)"
    )
    args = parser.parse_args()
    now = datetime.now(UTC).replace(microsecond=0)
    entries = args.include or DEFAULT_INCLUDE
    print(  # noqa: T201
        TEMPLATE.format(
            id=args.id,
            start=(now - timedelta(minutes=5)).isoformat(),
            end=(now + timedelta(hours=4)).isoformat(),
            include="\n".join(f"    - {entry}" for entry in entries),
            **LIMITS[args.limits],
        )
        + (ssh_section(args.ssh, args.ssh_sudo, args.ssh_only) if args.ssh else ""),
        end="",
    )


if __name__ == "__main__":
    main()
