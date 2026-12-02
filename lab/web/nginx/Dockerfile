# nginx for the web check family. VARIANT=weak plants weaknesses,
# VARIANT=hardened is a twin that must not be reported. Dummy content only.
FROM nginx:1.27.5
ARG VARIANT

# Self-signed certificate made at build time: no key is ever committed.
RUN openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=nginx-${VARIANT}.lab.test" \
        -keyout /etc/nginx/lab.key -out /etc/nginx/lab.crt 2>/dev/null \
    && chmod 600 /etc/nginx/lab.key

COPY ${VARIANT}/default.conf /etc/nginx/conf.d/default.conf
COPY ${VARIANT}/htdocs/ /usr/share/nginx/html/

# Weak: a gzip-compressed tar "backup" next to the stock welcome page.
RUN if [ "$VARIANT" = weak ]; then \
        cd /tmp && mkdir site && printf 'Sussus lab dummy backup\n' > site/README.txt \
        && tar czf /usr/share/nginx/html/backup.tar.gz site && rm -rf site; \
    else \
        rm -f /usr/share/nginx/html/50x.html; \
    fi \
    && chmod -R a+rX,go-w /usr/share/nginx/html
