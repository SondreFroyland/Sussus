# Apache httpd + PHP for the web check family. VARIANT=weak plants the
# weaknesses, VARIANT=hardened is its twin that must not be reported.
# Every secret-looking value in here is a dummy that is obviously fake.
FROM php:8.3.14-apache-bookworm
ARG VARIANT

# Self-signed certificate made at build time: no key is ever committed.
RUN a2enmod ssl headers info status \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=web-${VARIANT}.lab.test" \
        -keyout /etc/ssl/private/lab.key -out /etc/ssl/certs/lab.crt 2>/dev/null \
    && rm -f /etc/apache2/sites-enabled/000-default.conf

COPY ${VARIANT}/site.conf /etc/apache2/sites-enabled/lab.conf
COPY ${VARIANT}/common.conf /etc/apache2/lab-common.conf
COPY ${VARIANT}/htdocs/ /var/www/html/
COPY gen-zip.php /tmp/gen-zip.php

# Files git refuses to track (.env is git-ignored, a nested .git is never
# committed) are created here. The weak variant also gets the stock Debian
# default page and a small ZIP "backup".
COPY weak/dot-git /tmp/dot-git
RUN if [ "$VARIANT" = weak ]; then \
        cp /usr/share/apache2/default-site/index.html /var/www/html/index.html \
        && cp -r /tmp/dot-git /var/www/html/.git \
        && printf '%s\n' '# Sussus lab: dummy values only' 'APP_ENV=lab' \
            'APP_KEY=base64:bGFiLWR1bW15LW5vdC1hLXNlY3JldA==' 'DB_HOST=db.lab.test' \
            'DB_USERNAME=lab_dummy_user' 'DB_PASSWORD=lab-dummy-not-a-secret' \
            > /var/www/html/.env \
        && php /tmp/gen-zip.php > /var/www/html/backup.zip; \
    fi \
    && rm -rf /tmp/dot-git /tmp/gen-zip.php \
    && chown -R root:root /var/www/html && chmod -R a+rX,go-w /var/www/html
