# Planted weakness for ssh-protocol-v1: OpenSSH 6.7 (Debian 8, end of life),
# the last Debian release whose sshd still speaks SSH protocol 1. With
# "Protocol 2,1" it identifies as SSH-1.99; started with -o Protocol=1 it
# identifies as SSH-1.5. Nobody can log in: no passwords, no keys, no root.
FROM debian/eol:jessie-slim@sha256:bccddd08ad80784044efad7999b24418fee9205354120e3da18764d5a47f3c38
# Jessie's apt closes every descriptor up to the open-file limit before each
# child it starts. Build steps inherit the daemon's limit: 2^31 under Ubuntu
# 26.04's docker.io, where apt-get update spun at 100% CPU for minutes and the
# lab's 900 s start-up limit ran out (2026-12-07). A normal limit for this step.
RUN ulimit -n 1024 \
    && apt-get update \
    && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/sshd \
    && ssh-keygen -q -t rsa1 -N '' -f /etc/ssh/ssh_host_key
COPY sshd_config /etc/ssh/sshd_config
RUN /usr/sbin/sshd -t
CMD ["/usr/sbin/sshd", "-D", "-e"]
