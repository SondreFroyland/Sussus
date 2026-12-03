FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends vsftpd ucspi-tcp \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/vsftpd/empty /srv/ftp/pub \
    && echo "lab file" > /srv/ftp/pub/readme.txt
# Anonymous, read-only FTP: the planted weakness for the phase 4 check.
# vsftpd runs in inetd mode (listen=NO) under tcpserver, one process per
# connection. Its own standalone listener (listen=YES) dereferenced NULL after a
# few logins on GitHub runners (kernel 7.0, Docker 29; dmesg: "vsftpd segfault
# at 0"), with and without AppArmor/seccomp, never under strace: a race in its
# SIGCHLD handling. tcpserver hands vsftpd the real socket, as inetd would.
RUN printf '%s\n' \
    'listen=NO' \
    'anonymous_enable=YES' \
    'local_enable=NO' \
    'write_enable=NO' \
    'anon_root=/srv/ftp' \
    'no_anon_password=YES' \
    'secure_chroot_dir=/var/run/vsftpd/empty' \
    'seccomp_sandbox=NO' \
    > /etc/vsftpd.conf
# -H -R -l0: no DNS or ident lookups (the lab has no resolver for them).
CMD ["tcpserver", "-H", "-R", "-l0", "0.0.0.0", "21", "/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
