# rsync daemon. RSYNC_CONF selects the configuration: rsyncd-open.conf lists
# its modules (planted weakness), rsyncd-closed.conf lists none (twin).
# Both send a message of the day with a TAB line, which must not be taken
# for a module.
FROM alpine:3.20.3
RUN apk add --no-cache rsync \
    && mkdir -p /srv/public /srv/backups \
    && echo "lab file" > /srv/public/readme.txt \
    && echo "lab backup" > /srv/backups/backup.txt
COPY rsyncd-open.conf rsyncd-closed.conf /etc/
COPY motd-open.txt /etc/rsyncd-motd-open.txt
COPY motd-closed.txt /etc/rsyncd-motd-closed.txt
ENV RSYNC_CONF=/etc/rsyncd-open.conf
CMD ["sh", "-c", "exec rsync --daemon --no-detach --log-file=/dev/stdout --config=$RSYNC_CONF"]
