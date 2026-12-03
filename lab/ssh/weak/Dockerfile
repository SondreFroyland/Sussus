# Planted weakness for ssh-weak-kex, ssh-weak-cipher and ssh-weak-mac: a current
# OpenSSH (Debian 12) that is configured to also offer legacy algorithms.
# Nobody can log in: no passwords, no keys, no root.
FROM debian:bookworm-20251229-slim@sha256:d5d3f9c23164ea16f31852f95bd5959aad1c5e854332fe00f7b3a20fcc9f635c
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd
COPY weak.conf /etc/ssh/sshd_config.d/lab.conf
RUN /usr/sbin/sshd -t
CMD ["/usr/sbin/sshd", "-D", "-e"]
