FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends vsftpd \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/vsftpd/empty /srv/ftp/pub \
    && echo "lab file" > /srv/ftp/pub/readme.txt
# Anonymous, read-only FTP: the planted weakness for the phase 4 check.
RUN printf '%s\n' \
    'listen=YES' \
    'listen_ipv6=NO' \
    'anonymous_enable=YES' \
    'local_enable=NO' \
    'write_enable=NO' \
    'anon_root=/srv/ftp' \
    'no_anon_password=YES' \
    'secure_chroot_dir=/var/run/vsftpd/empty' \
    'background=NO' \
    'seccomp_sandbox=NO' \
    > /etc/vsftpd.conf
CMD ["/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
