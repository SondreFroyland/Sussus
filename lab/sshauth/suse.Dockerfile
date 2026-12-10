# SSH login target on openSUSE Leap 15.6 (docs/ssh-suse.md): rpm matching against SUSE's
# advisories. Two packages are put back to older update builds (positive controls from
# SUSE's data: libopenssl3 for openssl-3, libxml2-2 for libxml2); openssh-server and sudo
# come from the current Leap 15.6 repositories (negative control). Build context:
# lab/sshauth. sshd_config is 0640 here and /etc/sudoers.d 0750; sudo with the scan rule.
# Leap 15.6 keeps its rpm database under /usr/lib/sysimage/rpm.
FROM opensuse/leap:15.6@sha256:79be7751205ea84559990fb76b1bec71e38d6fad41c70a4f6c921b803b58f421
RUN zypper -n --gpg-auto-import-keys refresh \
    && zypper -n install --no-recommends --oldpackage --force-resolution \
         libopenssl3=3.1.4-150600.5.33.1 libxml2-2=2.10.3-150500.5.23.1 \
    && zypper -n install --no-recommends openssh-server sudo \
    && zypper -n clean --all && rm -f /etc/ssh/ssh_host_*
COPY common /lab/common
COPY keys /lab/keys
RUN sh /lab/common/setup.sh 187 hardened no rule && rm -rf /lab
CMD ["/usr/local/sbin/entrypoint.sh"]
