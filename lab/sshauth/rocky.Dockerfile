# SSH login target on an old Rocky Linux 9 (rpm parser; whether the scan account can read
# the RHEL family's sshd_config). Build context: lab/sshauth. No upgrade: only openssh and
# what it needs come from the current Rocky 9 repositories. The image carries systemd's
# /run/nologin (removed at boot on a real host), which makes PAM refuse every login.
FROM rockylinux:9.0-minimal@sha256:76e6c4b20f261774b3486d92d9fcd748fa58c4e1ce33aa0194cd32b2bc09c6c0
RUN microdnf install -y openssh-server shadow-utils sudo \
    && microdnf clean all && rm -f /etc/ssh/ssh_host_* \
    && rm -f /run/nologin /var/run/nologin
COPY common /lab/common
COPY keys /lab/keys
RUN sh /lab/common/setup.sh 183 hardened no rule && rm -rf /lab
CMD ["/usr/local/sbin/entrypoint.sh"]
