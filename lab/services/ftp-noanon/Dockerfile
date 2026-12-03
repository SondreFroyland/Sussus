# Hardened twin of the base lab's anonymous vsftpd (172.28.0.21): anonymous
# login is off. Local logins are on (vsftpd refuses to serve with both off),
# but no account has a password, so "anonymous" is just an unknown user:
# USER answers 331 and PASS answers 530.
# Runs in inetd mode under tcpserver, like lab/ftp (see the reason there).
FROM debian:12.8-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends vsftpd ucspi-tcp \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/vsftpd/empty
RUN printf '%s\n' \
    'listen=NO' \
    'anonymous_enable=NO' \
    'local_enable=YES' \
    'write_enable=NO' \
    'secure_chroot_dir=/var/run/vsftpd/empty' \
    'seccomp_sandbox=NO' \
    > /etc/vsftpd.conf
CMD ["tcpserver", "-H", "-R", "-l0", "0.0.0.0", "21", "/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
