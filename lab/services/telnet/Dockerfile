# busybox telnetd with a login prompt (planted weakness: Telnet at all).
# The same image runs busybox httpd on port 23 as the negative control: a
# service on the Telnet port that does not speak Telnet.
FROM alpine:3.20.3
RUN apk add --no-cache busybox-extras \
    && mkdir -p /srv/www && echo "lab page" > /srv/www/index.html
CMD ["busybox-extras", "telnetd", "-F", "-p", "23", "-l", "/bin/login"]
