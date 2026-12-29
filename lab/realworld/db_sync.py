"""``sussus db sync`` that waits when GitHub's limit for anonymous requests is reached.

usage: db_sync.py DB SOURCE [SOURCE ...]

The CVE List is a release on GitHub, and Sussus asks for it without an account. GitHub
answers a limited number of such requests per hour and address, and its own runners share
their addresses. That answer, and no other failure, is tried again after ten minutes, at most
three times in all: count 20 minutes of waiting into the job's timeout.

Exit status: that of the sync that failed, else 0. Each source is synced on its own, so that
one that is done is not fetched again.
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from collections.abc import Callable

TRIES = 3
WAIT = 600  # seconds
_LIMIT = re.compile(r"HTTP (?:403|429) from api\.github\.com\b")


def run(db: str, source: str) -> tuple[int, str]:
    """One sync: its exit status and what it said, which is also printed as it comes."""
    command = ["sussus", "db", "sync", "--source", source, "--db", db]
    said = []
    with subprocess.Popen(  # noqa: S603
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    ) as process:
        for line in process.stdout or ():
            print(line, end="", flush=True)  # noqa: T201
            said.append(line)
    return process.returncode, "".join(said)


def sync(db: str, source: str, wait: Callable[[float], None] = time.sleep) -> int:
    for left in reversed(range(TRIES)):
        status, said = run(db, source)
        if not (status and left and _LIMIT.search(said)):
            break
        print(  # noqa: T201
            f"GitHub's limit for anonymous requests: trying again in {WAIT // 60} minutes",
            flush=True,
        )
        wait(WAIT)
    return status


def main() -> int:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    db, *sources = sys.argv[1:]
    failed = [status for source in sources if (status := sync(db, source))]
    return failed[0] if failed else 0


if __name__ == "__main__":
    sys.exit(main())
