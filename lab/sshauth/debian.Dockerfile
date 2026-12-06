# SSH login targets on Debian 12 (lab/compose.d/sshauth.yml). Build context: lab/sshauth.
#   BASE     a dated Debian image: an old one stays old (.180), UPGRADE=yes brings
#            every package up to date at build time (.181, .184, .185)
#   HOST     which lab host key to serve (keys/host_<HOST>_ed25519)
#   VARIANT  weak (planted sshd settings) or hardened
#   PASSWORD_MATCH  yes: password login for the scan account from the scanner only
#   SUDO     none, norule, rule or planted (common/setup.sh; docs/ssh-sudo.md)
ARG BASE
FROM ${BASE}
ARG HOST
ARG VARIANT=hardened
ARG UPGRADE=no
ARG PASSWORD_MATCH=no
ARG SUDO=none
RUN apt-get update \
    && if [ "$UPGRADE" = yes ]; then apt-get upgrade -y --no-install-recommends; fi \
    && apt-get install -y --no-install-recommends openssh-server \
    && if [ "$SUDO" != none ]; then apt-get install -y --no-install-recommends sudo; fi \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY common /lab/common
COPY keys /lab/keys
RUN sh /lab/common/setup.sh "$HOST" "$VARIANT" "$PASSWORD_MATCH" "$SUDO" \
    && if [ "$VARIANT" = weak ]; then \
        install -m 0666 /dev/null /usr/local/bin/lab-report-tool \
        && install -d -m 0777 /etc/lab-drop; \
    fi \
    && rm -rf /lab
CMD ["/usr/local/sbin/entrypoint.sh"]
