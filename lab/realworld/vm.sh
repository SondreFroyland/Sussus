#!/usr/bin/env bash
# Boot a cloud image under QEMU/KVM with a Sussus scan account, for the
# real-world check (.github/workflows/realworld.yml, docs/realworld-check.md).
#
# usage: vm.sh WORKDIR IMAGE
#
# WORKDIR gets: scan_ed25519 (scan account key), admin_ed25519 (the `ops`
# account, for the package manager's answer), host_ed25519.pub (the pinned
# host key), credentials.yaml, ops.sh (runs a command as `ops`), console.log.
# The VM's SSH port is 127.0.0.1:2222; QEMU's user network shows the scanner
# as 10.0.2.2, which the scan key's from= names.
set -euo pipefail
work=$1
image=$2
cd "$work"

ssh-keygen -q -t ed25519 -N '' -C '' -f scan_ed25519
ssh-keygen -q -t ed25519 -N '' -C '' -f admin_ed25519
ssh-keygen -q -t ed25519 -N '' -C '' -f host_ed25519
{
  echo '#cloud-config'
  echo 'ssh_pwauth: false'
  # No updates of their own while the check runs: the inventory must stay put.
  echo 'package_update: false'
  echo 'package_upgrade: false'
  echo 'bootcmd:'
  echo '  - [sh, -c, "systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service dnf-makecache.timer >/dev/null 2>&1 || true"]'
  echo 'users:'
  echo '  - name: ops'
  echo '    sudo: "ALL=(ALL) NOPASSWD:ALL"'
  echo '    shell: /bin/bash'
  echo '    ssh_authorized_keys:'
  echo "      - $(cat admin_ed25519.pub)"
  echo '  - name: sussus-scan'
  echo '    shell: /bin/bash'
  echo '    lock_passwd: true'
  echo '    ssh_authorized_keys:'
  echo "      - 'restrict,from=\"10.0.2.2\" $(cat scan_ed25519.pub)'"
  echo 'ssh_deletekeys: true'
  echo 'ssh_genkeytypes: [rsa, ecdsa]'
  echo 'ssh_keys:'
  echo '  ed25519_private: |'
  sed 's/^/    /' host_ed25519
  echo "  ed25519_public: $(cat host_ed25519.pub)"
  echo 'write_files:'
  echo '  - path: /etc/sudoers.d/sussus-scan'
  echo "    permissions: '0440'"
  echo '    content: |'
  echo '      Cmnd_Alias SUSSUS_SCAN = /usr/sbin/sshd -T, /usr/bin/cvtsudoers -f json /etc/sudoers'
  echo '      sussus-scan ALL=(root) NOPASSWD: SUSSUS_SCAN'
} > user-data
printf 'instance-id: realworld\nlocal-hostname: realworld\n' > meta-data
cloud-localds seed.img user-data meta-data
rm -f host_ed25519  # the VM has it now; only the public half is pinned
printf 'scan-key:\n  key_file: scan_ed25519\n' > credentials.yaml
chmod 0600 credentials.yaml scan_ed25519 admin_ed25519

qemu-img create -q -f qcow2 -F qcow2 -b "$image" vm.qcow2 20G
qemu-system-x86_64 -enable-kvm -cpu host -m 3072 -smp 2 \
  -drive file=vm.qcow2,if=virtio -drive file=seed.img,if=virtio,format=raw \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
  -display none -serial file:console.log -daemonize -pidfile qemu.pid

cat > ops.sh <<'EOF'
#!/bin/sh
exec ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=10 -i "$(dirname "$0")/admin_ed25519" -p 2222 ops@127.0.0.1 "$@"
EOF
chmod +x ops.sh
for i in $(seq 1 72); do
  if ./ops.sh 'cloud-init status --wait >/dev/null 2>&1; true'; then
    echo "VM up after about $((i * 5)) s"
    exit 0
  fi
  sleep 5
done
echo "VM did not come up" >&2
tail -n 60 console.log >&2 || true
exit 1
