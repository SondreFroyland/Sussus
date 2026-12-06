"""Runs INSIDE the lab scanner container (copied to /work by test_lab.py).

The positive control for the SSH canaries: one deliberate login with the lab
key to a host Sussus must never log in to (.184, not listed; .185, a host key
that is not the pinned one), so the test can show that such a login *would*
appear in the target's sshd log and forced-command log before it asserts that
the scan left none. Test code, not Sussus: it accepts any host key on purpose.

    python /work/lab_ssh_control.py ADDRESS KEY_FILE
"""

from __future__ import annotations

import asyncio
import sys
import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import asyncssh


async def main(address: str, key_file: str) -> None:
    async with asyncssh.connect(
        address,
        username="sussus-scan",
        client_keys=[key_file],
        known_hosts=None,
        agent_path=None,
        config=None,
        request_pty=False,
    ) as connection:
        result = await connection.run("lab-positive-control", check=False)
        print(f"control {address}: exit {result.exit_status}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
