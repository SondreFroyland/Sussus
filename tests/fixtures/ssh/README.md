# Recorded SSH command output

`<name>/os-release` and `<name>/packages` (debian12, ubuntu2404, rocky9, alpine320) are the
inventory commands' output from stock images, recorded for S1 (decision log "Authenticated
SSH scanning", `docs/data-sources.md`).

Level config (S3), recorded 2026-12-06 by running the exact command strings of
`sussus.net.ssh.COMMANDS` as the scan account, each file being the command's stdout and
`<command>.exit` its exit status:

| Folder | Where | Notes |
|---|---|---|
| `lab180` | lab image `sshauth-debian-old` (.180) | `weak.conf` planted settings, `/etc/lab-drop` and `/usr/local/bin/lab-report-tool` world-writable |
| `lab181` | lab image `sshauth-debian-current` (.181) | hardened, password login only in a `Match User sussus-scan Address 172.28.0.250` block |
| `lab182` | lab image `sshauth-alpine-old` (.182) | Alpine 3.17: no `Include`, so the drop-in command does not run there (its file is empty). Since S4 the image has sudo, whose `/etc/sudoers.d` is 0750: `world-writable` exits 1 (re-recorded) |
| `lab183` | lab image `sshauth-rocky-old` (.183) | Rocky 9: `sshd_config` 0600 (exit 1), `sshd_config.d` 0700 (`#sussus-unreadable`), no `find` (exit 127) |
| `ubuntu2404` | stock `ubuntu:24.04` with `openssh-server` 1:9.6p1-3ubuntu13.20 from the archive, as a plain user | stock `sshd_config` (Include, defaults); `find` exits 1 with no paths (directories a plain user cannot read) |

The lab images are built from `lab/sshauth/` (`lab/compose.d/sshauth.yml`).

`ssh.sudo` (S4, `docs/ssh-sudo.md`), recorded 2026-12-06 the same way in the same lab
images, built with sudo: `<lab18x>/sshd-effective` and `<lab18x>/sudoers` are the stdout of
`sudo -n /usr/sbin/sshd -T` and `sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers` as the
scan account. `<command>.stderr` is kept where stderr was not empty. That is only .182,
which has sudo but no rule ("sudo: a password is required", exit 1). .180 has the scan
rule and the planted `deploy ALL=(ALL) NOPASSWD: ALL`; .181 and .183 have the scan rule
only.

`sudoers/<image>-<n>.json` are `cvtsudoers -f json /etc/sudoers` (as root) for the
sudoers cases of the S4 truth table. `<image>` is a throwaway container of the lab image
`sussus-lab-sshauth-<image>` with sudo installed: Debian 12 sudo 1.9.13p3, Alpine 3.17
1.9.12p2, Rocky 9 1.9.17p2. `<image>-<n>.truth` is sudo's own answer for each test user:
`yes` when `su <user> -c 'sudo -n -u root /usr/bin/id -u'` exited 0, else `no`. alice is
in group wheel2 and lee in group nopw. Case 8 names the container's host name, so it was
recorded on Debian only (Rocky's minimal image has no `hostname`). The three sudo versions
gave the same answers in every case.

`alma8-nodejs20` (2026-12-07, `docs/ssh-rpm.md`): `almalinux:8` at
`sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342` (AlmaLinux 8.10)
after `dnf module install nodejs:20/minimal`, recorded as a plain user with the exact texts
of the `rpm` and `rpm-modules` commands: `os-release`, `packages`, `rpm-modules` and its
`.exit`. Four packages carry the label `nodejs:20:8100020260415210249:9edba152`.

`rocky99` and `alma8-nodejs20/dnf-security` (2026-12-07, `docs/ssh-rpm.md`): `rockylinux:9`
at `sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4` (Rocky 9.9),
recorded the same way (`os-release`, `packages`, `rpm-modules`), plus `dnf-security`: the
sorted output of `dnf -q updateinfo list --security` run as root in the same container
right after, against the live repositories. The matcher test expects the same source
packages and advisories from the recorded slices (`tests/fixtures/vulndb/distro`).

SUSE and openSUSE (2026-12-08, `docs/ssh-suse.md`): `packages` is the output of the `rpm`
command's query string and `os-release` the image's file, read as root in the container.
`zypper-security-cves` is the sorted set of CVE ids in the issue lists of the needed patches
of `zypper --xmlout list-patches --category security`, run in the same container right
after against the live repositories.

| Folder | Image | State |
|---|---|---|
| `leap156-old` | `opensuse/leap:15.6@sha256:79be7751205ea84559990fb76b1bec71e38d6fad41c70a4f6c921b803b58f421` | libopenssl3 3.1.4-150600.5.33.1, libxml2-2 2.10.3-150500.5.23.1, libcurl4 8.6.0-150600.4.21.1, libsqlite3-0 3.44.0-150000.3.23.1 installed with `zypper install --oldpackage` |
| `leap160-old` | `opensuse/leap:16.0@sha256:d6beaafc1474b65014958cc519a5cecaa4807e7c392cd147a7884375e6d29fff` | libopenssl3 3.5.0-160000.6.1, libxml2-2 2.13.8-160000.2.2, libsqlite3-0 3.50.4-160000.1.2, glibc 2.40-160000.2.2 the same way |
| `tumbleweed` | `opensuse/tumbleweed@sha256:5f17437a9fade81a4a216cacf1996430daf83d62ea1bd55ed290bac0f5dff7ac` (snapshot 20261206) | stock; no `zypper-security-cves` (Tumbleweed is updated with `zypper dup`, not patches) |
| `sle156` | `registry.suse.com/suse/sle15@sha256:c4bd6f1a43a3d80e9345e75a0e115e9a34daee55120ad4ba2f14d71bd29ba1eb` (SLES 15 SP6) | stock; zypper found no patch (empty file) |
| `lab187` | lab image `sshauth-suse` (.187, `lab/sshauth/suse.Dockerfile`) | `packages` and `os-release` only, for the slices |

`windows/` (2026-12-26, `docs/ssh-windows.md`): the eight `win-*` commands, one JSON file per
release: `commands.<id>` holds `exit` and `stdout`, `source` says where the answers come from.
`server2016-image` and `server2019-image` are DERIVED from the registry of Microsoft's container
images, without the names that the update layer marks as deleted; the others were recorded over SSH
on GitHub's machines, as the account that `docs/ssh-scan-account-windows.md` makes.

`windows/settings/` (2026-12-27, `docs/ssh-windows-config.md`): the commands of level `config` on the
same three of GitHub's machines, with their error texts. `states.default` is the machine as it was,
`states.weak` after an administrator had set `SMB1` to 1 and the policy value `UserAuthentication` to 0.
None of the three has the SMBv1 driver. `controls` are a value that is absent below a key that can be
read, a key that is absent, and a key that the account may not read, made for the recording.
