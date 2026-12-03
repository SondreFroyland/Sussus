# Hardened twin of the base lab's anonymous vsftpd (172.28.0.21): anonymous
# login is off. Local logins are on (vsftpd refuses to serve with both off),
# but no account has a password, so "anonymous" is just an unknown user:
# USER answers 331 and PASS answers 530.
FROM debian:12.8-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends vsftpd \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/vsftpd/empty
RUN printf '%s\n' \
    'listen=YES' \
    'listen_ipv6=NO' \
    'anonymous_enable=NO' \
    'local_enable=YES' \
    'write_enable=NO' \
    'secure_chroot_dir=/var/run/vsftpd/empty' \
    'background=NO' \
    'seccomp_sandbox=NO' \
    'isolate=NO' \
    'isolate_network=NO' \
    > /etc/vsftpd.conf
CMD ["/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
