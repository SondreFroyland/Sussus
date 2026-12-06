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
| `lab182` | lab image `sshauth-alpine-old` (.182) | Alpine 3.17: no `Include`, so the drop-in command does not run there (its file is empty) |
| `lab183` | lab image `sshauth-rocky-old` (.183) | Rocky 9: `sshd_config` 0600 (exit 1), `sshd_config.d` 0700 (`#sussus-unreadable`), no `find` (exit 127) |
| `ubuntu2404` | stock `ubuntu:24.04` with `openssh-server` 1:9.6p1-3ubuntu13.20 from the archive, as a plain user | stock `sshd_config` (Include, defaults); `find` exits 1 with no paths (directories a plain user cannot read) |

The lab images are built from `lab/sshauth/` (`lab/compose.d/sshauth.yml`).
