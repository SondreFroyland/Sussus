# SSH login target on AlmaLinux 8.10 with the nodejs:20 module stream (docs/ssh-rpm.md):
# rpm matching against AlmaLinux's advisories, module packages matched by their stream
# (the rpm-modules command runs), nodejs:22's advisories must not touch nodejs:20.
# Build context: lab/sshauth. No upgrade: the image's packages stay as released; only
# openssh-server, sudo and the module come from the current AlmaLinux 8 repositories.
# sshd_config is 0600 here, as on Rocky; sudo with the documented scan rule.
FROM almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342
RUN dnf -y -q module install nodejs:20/minimal \
    && dnf -y -q install openssh-server sudo \
    && dnf clean all && rm -f /etc/ssh/ssh_host_* \
    && rm -f /run/nologin /var/run/nologin
COPY common /lab/common
COPY keys /lab/keys
RUN sh /lab/common/setup.sh 186 hardened no rule && rm -rf /lab
CMD ["/usr/local/sbin/entrypoint.sh"]
