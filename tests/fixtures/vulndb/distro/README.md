# Distribution advisory fixtures (Debian, Ubuntu, Alpine)

Recorded on **2026-12-06**. Nothing here is hand-written: every file is a byte-exact
member of the export named below (MD5 after the file name). Requests were
unauthenticated, with a generic User-Agent.

| File | Export | Why it is here |
|---|---|---|
| `DSA-5496-1.json` (`4276458a729f477c046154318a1dbdd5`) | OSV `Debian/all.zip` (90,935,820 B, `last-modified` 2026-12-06 17:03 UTC) | an advisory with a CVE in `upstream`, several releases |
| `DEBIAN-CVE-2023-4863.json` (`902e88955fd409781db524262ad05a68`) | same | tracker rows with urgency `unimportant` (chromium, no `~deb12u` suffix) |
| `DEBIAN-CVE-2024-6156.json` (`2b3a861a50a102deb3d9d4ab347702c5`) | same | tracker entries without a fix (`end-of-life`, `not yet assigned`) |
| `DSA-6057-1.json` (`f4ac29d83da230ad067f53903aa66517`) | same | lxd on Debian 12: the DSA has a fix ... |
| `DEBIAN-CVE-2025-64507.json` (`55c035ba9f3877205f62f4a5d7c9150d`) | same | ... the tracker says `end-of-life`, no fix (the DSA wins) |
| `DLA-0016-1.json` (`38f6a9a7351ce4f260d3a10d4760eae1`) | same | no CVE, ecosystem `Debian:6.0` (not read) |
| `USN-6369-1.json` (`6641f9e42e6dfaaded718cb5dcf411f0`) | Canonical `osv-all.tar.xz` (70,003,356 B, `last-modified` 2026-12-04 20:01 UTC), member `osv/usn/` | a USN: `upstream` holds `UBUNTU-CVE-*` only |
| `UBUNTU-CVE-2024-48916.json` (`4adc8779047ba2774ae6c67a914ace97`) | same, member `osv/cve/2024/` | a tracker record, fixed in several releases |
| `LSN-0065-1.json` (`1b30ab44c94de0cecabec3e8f5988e03`) | same, member `osv/lsn/` | Livepatch: skipped |
| `ALPINE-CVE-2023-4863.json` (`f7f8121b3ec87fb22f5b4fa5e9ec402a`) | OSV `Alpine/all.zip` (10,218,049 B) | fix-only data, ecosystems `Alpine:v3.x` |

Slices for the recorded inventories in `tests/fixtures/ssh/` and for the lab's SSH targets
(built with a script from the same exports; every member is a byte-exact record, only the
container is new). The lab inventories were read from the built images
`sussus-lab-sshauth-debian-old`, `-debian-current` and `-alpine-old` on 2026-12-06:

| File | Holds | Records |
|---|---|---|
| `debian12-slice.zip` | every record of the Debian export with an entry for `Debian:12` and a source package installed in `ssh/debian12/packages` or in lab .180/.181 | 1,335 |
| `alpine-slice.zip` | every record of the Alpine export with an entry for `Alpine:v3.20` and an origin in `ssh/alpine320/packages`, or for `Alpine:v3.17` and an origin in lab .182 | 141 |
| `ubuntu2404-slice.tar.xz` | every `osv/usn/` and `osv/cve/` member of Canonical's tarball with an entry for `Ubuntu:24.04:LTS` and a source package installed in `ssh/ubuntu2404/packages`, under its original member name | 320 |
