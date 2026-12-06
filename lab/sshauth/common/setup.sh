#!/bin/sh
# Build step shared by every sshauth image: the scan account, its key and
# password, the lab host key, and the sshd configuration.
#   setup.sh <host> <weak|hardened> <password-match: yes|no> [sudo]
#   sudo (docs/ssh-sudo.md; the image installs the sudo package first):
#     none     no sudoers change (the default)
#     norule   sudo installed, no rule for the scan account (.182)
#     rule     the documented rule (sudoers-sussus)
#     planted  the rule plus a service account with NOPASSWD: ALL (.180)
set -eu
host=$1 variant=$2 password_match=$3 sudo=${4:-none}
cd /lab
id sussus-scan >/dev/null 2>&1 || {
    if command -v useradd >/dev/null; then
        useradd --create-home --shell /bin/sh sussus-scan
    else
        adduser -D -s /bin/sh sussus-scan
    fi
}
# A password also unlocks the account (Alpine and RHEL refuse a locked one).
printf 'sussus-scan:%s\n' "$(head -n 1 keys/scan-password)" | chpasswd
# The account cannot change its own authorized_keys: root owns them.
mkdir -p /home/sussus-scan/.ssh
cp keys/scan_ed25519.pub /home/sussus-scan/.ssh/authorized_keys
chown -R root:root /home/sussus-scan/.ssh
chmod 0755 /home/sussus-scan/.ssh
chmod 0644 /home/sussus-scan/.ssh/authorized_keys
# The pinned host key (the engagement's host_keys); .185 serves one that is not pinned.
cp "keys/host_${host}_ed25519" /etc/ssh/lab_host_ed25519_key
cp "keys/host_${host}_ed25519.pub" /etc/ssh/lab_host_ed25519_key.pub
chmod 0600 /etc/ssh/lab_host_ed25519_key
mkdir -p /usr/local/sbin
install -m 0755 common/sussus-lab-log /usr/local/sbin/sussus-lab-log
install -m 0755 common/entrypoint.sh /usr/local/sbin/entrypoint.sh
# Lab settings first (the first value wins), the distribution's file after them;
# writing through "cat >" keeps the file's own mode (0600 on the RHEL family).
config=/etc/ssh/sshd_config
sed '/^[[:space:]]*Subsystem[[:space:]]/d' "$config" > /tmp/distro.conf
cat common/lab-head.conf "common/${variant}.conf" /tmp/distro.conf > /tmp/sshd_config
if [ "$password_match" = yes ]; then cat common/password-match.conf >> /tmp/sshd_config; fi
cat /tmp/sshd_config > "$config"
rm -f /tmp/distro.conf /tmp/sshd_config
case "$sudo" in
    rule|planted)
        install -m 0440 common/sudoers-sussus /etc/sudoers.d/sussus-scan
        if [ "$sudo" = planted ]; then
            if command -v useradd >/dev/null; then
                useradd --no-create-home --shell /usr/sbin/nologin deploy
            else
                adduser -D -H -s /sbin/nologin deploy
            fi
            install -m 0440 common/sudoers-planted /etc/sudoers.d/lab-deploy
        fi
        visudo -c >/dev/null ;;
    norule) visudo -c >/dev/null ;;
    none) ;;
    *) echo "setup.sh: unknown sudo mode $sudo" >&2; exit 1 ;;
esac
mkdir -p /run/sshd
/usr/sbin/sshd -t
