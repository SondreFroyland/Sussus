#!/bin/sh
# Runs as root: drains the command FIFO into a root-owned log, then starts sshd.
set -eu
mkdir -p /run/sussus-lab /var/log/sussus-lab /run/sshd
[ -p /run/sussus-lab/commands.fifo ] || mkfifo -m 0622 /run/sussus-lab/commands.fifo
chmod 0622 /run/sussus-lab/commands.fifo
touch /var/log/sussus-lab/commands.log
chmod 0644 /var/log/sussus-lab/commands.log
(
    # Open for reading and writing: the reader never sees end-of-file between clients.
    exec 3<>/run/sussus-lab/commands.fifo
    cat <&3 >> /var/log/sussus-lab/commands.log
) &
# -e: sshd's log (LogLevel VERBOSE: every authentication attempt) goes to docker logs.
exec /usr/sbin/sshd -D -e
