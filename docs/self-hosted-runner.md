# Running the lab job on a self-hosted runner in WSL

The `lab` job (`.github/workflows/lab.yml`, 35-50 minutes) can run on the owner's own PC instead
of on GitHub's runners, so it does not use the account's Actions minutes. This guide sets up a
GitHub Actions runner in WSL2 (Debian or Ubuntu).

The GitHub and WSL facts below were read from GitHub's and Microsoft's documentation on
2026-12-07 (sources at the end). On 2026-12-07 the owner set it up this way on a laptop with
WSL 3.0.5 and **Ubuntu 26.04** (runner `wsl-lab`, runner version 2.338.2). The fixes that took
are written into the steps below. The Debian variant has not been run.

## 0. Before you start

- Repository: **private**. GitHub recommends self-hosted runners for private repositories only,
  because on a public repository a fork's pull request could run code on your machine.
  If the repository is public: `ci.yml` and `lab.yml` send a fork's pull request to GitHub's
  runners, but a fork can edit those files in its pull request, so also set Settings ->
  Actions -> General -> "Require approval for all external contributors", and approve a
  fork's run only after reading its changes to `.github/`. Safer still: unset `LAB_RUNNER` and
  `CI_RUNNER` (everything then runs on GitHub's runners) or remove the runner.
- The runner runs whatever a workflow in this repository says, as its own Linux user, with
  Docker access. Docker access amounts to root inside WSL. Only you push to the repository, so
  that is your own code. Do not add collaborators while the runner is registered without
  thinking about this.
- `lab.yml` skips two steps on a self-hosted runner (`runner.environment != 'github-hosted'`):
  the AppArmor `sysctl` and the disk cleanup that deletes toolchains. Nothing in the workflow
  changes your machine outside the runner's work folder and Docker.
- The `CI` jobs (`quality`, `package`) run on GitHub's runners (since 2026-12-26). They run here
  only if the variable `CI_RUNNER` names this runner's label, and then need Chromium's system
  libraries once (section 5, "CI jobs"). With one runner, the jobs run one after another.

## 1. WSL: systemd and no idle shutdown

The runner should run as a systemd service, and WSL must not shut the distro down while it
waits for jobs.

1. In Debian (WSL), switch systemd on, if it is not already. Add this to `/etc/wsl.conf`
   with `sudo nano /etc/wsl.conf`:

   ```ini
   [boot]
   systemd=true
   ```

   This needs WSL 0.67.6 or newer. Check with `wsl --version` in PowerShell, and update with
   `wsl --update`.

2. In Windows, create or edit `%UserProfile%\.wslconfig`, for example
   `C:\Users\<you>\.wslconfig`:

   ```ini
   [general]
   instanceIdleTimeout=-1
   ```

   Microsoft documents `instanceIdleTimeout` as "the number of milliseconds that a distro is
   idle, before it is shut down. Set to -1 to disable auto shutdown" (default 15000). This is
   needed because, in Microsoft's words, "systemd services will NOT keep your WSL instance
   alive".

3. Restart WSL from PowerShell, then open Debian again and check:

   ```powershell
   wsl --shutdown
   wsl -d Debian -e systemctl is-system-running
   ```

   `running` or `degraded` is fine. `offline` or an error means systemd is not on.

4. WSL does not start by itself when Windows boots. Something has to start the distro once
   after each login. The simplest way is a Windows Task Scheduler task:
   - Trigger: "At log on".
   - Action: program `wsl.exe`, arguments `-d Debian -e true`.

   With `instanceIdleTimeout=-1` the distro should then stay up. This is not verified: check
   it with `wsl --list --running` a few minutes later.

## 2. Docker, and a user for the runner

Install Docker from the distribution's own packages, inside WSL, not through Docker Desktop.
The lab has been run under Debian's `docker.io`, and this way Docker starts with systemd,
without any Windows app running. On Ubuntu 26.04, `docker.io` does not bring Compose v2 or
buildx, and the lab needs both (`docker compose`, and `up --build`). Without them,
`docker compose ...` fails with "unknown shorthand flag: 'f'":

```sh
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 docker-buildx
sudo systemctl enable --now docker
```

If Docker Desktop is installed too, leave its WSL integration off for this distribution.

Then, still inside the distribution:

```sh
sudo useradd --create-home --shell /bin/bash ghrunner
sudo usermod -aG docker ghrunner
sudo -u ghrunner docker ps          # must work without sudo
sudo -u ghrunner df -h ~ghrunner    # the lab's images take tens of GB
sudo -u ghrunner docker compose version && sudo -u ghrunner docker buildx version
```

Commands in this guide run **inside** the distribution (prompt `user@host:~$`). Run
`wsl -d Ubuntu` (or `Debian`) in PowerShell first: in PowerShell itself, `sudo` is Windows'
own and refuses. Paste one line at a time. A line pasted after `exit` or `sudo -iu` goes to the
wrong shell.

The runner's work folder and the uv cache live in `~ghrunner`, on the Linux disk. That keeps
them off `/mnt/d`, as for the venv.

## 3. Register the runner

1. On GitHub, open the repository's **Settings → Actions → Runners → New self-hosted
   runner**. Choose **Linux** and **x64**.
2. GitHub shows the commands to run: download, check and unpack the runner, then
   `./config.sh --url https://github.com/SondreFroyland/Sussus --token <token>`. Run them as
   `ghrunner`, in a folder of its own:

   ```sh
   sudo -iu ghrunner
   mkdir actions-runner && cd actions-runner
   # paste GitHub's download, check and tar commands here
   # then GitHub's ./config.sh line; the token is valid for one hour
   ```

3. `config.sh` asks a few questions:
   - name: for example `wsl-lab`;
   - additional labels: `sussus-lab`;
   - work folder: keep `_work`.

   On Ubuntu 26.04, `config.sh` first stopped with "Libicu's dependencies is missing for
   Dotnet Core 6.0". Install them from your own user (`ghrunner` has no sudo), then run
   `config.sh` again (the token stays valid for its hour):

   ```sh
   sudo /home/ghrunner/actions-runner/bin/installdependencies.sh
   ```

   Then check that it connects by running `./run.sh` once. It should print
   "Connected to GitHub" and then "Listening for Jobs". Stop it with Ctrl+C. Then `exit`
   back to your own user.

## 4. Run it as a service

From your own user. Ubuntu makes home directories 0750, so your own user cannot `cd` into
`~ghrunner`; let sudo do it:

```sh
sudo sh -c 'cd /home/ghrunner/actions-runner && ./svc.sh install ghrunner'
sudo sh -c 'cd /home/ghrunner/actions-runner && ./svc.sh start'
sudo sh -c 'cd /home/ghrunner/actions-runner && ./svc.sh status'
```

The runner now starts with the distro. Under **Settings → Actions → Runners** it should show
as "Idle". Check that `sussus-lab` is among its labels.

## 5. Send the lab job to it

Open **Settings → Secrets and variables → Actions → Variables → New repository variable** and
set:

| Name | Value |
|---|---|
| `LAB_RUNNER` | `sussus-lab` |

`lab.yml` reads it in `runs-on: ${{ vars.LAB_RUNNER || 'ubuntu-latest' }}`. Delete the
variable to go back to GitHub's runners. One run can go there while the variable is set, for
example when this runner is busy: Actions → Lab → Run workflow, runner `ubuntu-latest`.

Test it with **Actions → Lab → Run workflow**. While it runs, `docker ps` in Debian shows the
lab containers.

### CI jobs

`quality` (ruff, mypy, pytest on Python 3.12 and 3.13) and `package` run on GitHub's runners.
From 2026-12-07 to 2026-12-26 they followed `LAB_RUNNER`, because the repository was private and
the Actions minutes had run out. With one runner they then queued behind the lab: on 2026-12-26
`package` waited 38 minutes for 12 seconds of work, and one `quality` job 45 minutes. GitHub's
standard runners are free and unlimited for a public repository (4 CPUs, 20 jobs at a time on the
Free plan; GitHub's billing, runner and limits pages, read 2026-12-26).

To run them on your own runner, set the variable `CI_RUNNER` to its label, and delete it to go
back. On a self-hosted runner `quality` skips the AppArmor `sysctl` and installs
Chromium without `--with-deps` (that needs sudo). Its system libraries are installed once,
from your own user, with the Playwright of the checkout the lab job has already synced
(Playwright 1.65 lists Ubuntu 26.04):

```sh
sudo /home/ghrunner/actions-runner/_work/Sussus/Sussus/.venv/bin/playwright install-deps chromium
```

Without them, `tests/scope/test_browser_containment.py` does not fail: on `wsl-lab` it hung
at about 5% of the tests until the job's 10-minute timeout cancelled it (2026-12-07). The
Tests step runs pytest with `faulthandler_timeout=120`, so a test that hangs prints its stack
to the log. With the libraries installed, both `quality` jobs and `package` passed there
(5528 tests in about 2 minutes 15 seconds; since 2026-12-26 they run in eight processes).
uv downloads Python 3.12 and 3.13 itself.

Notes:

- If the PC is off or WSL is stopped, the job waits in the queue. GitHub fails it if no runner
  picks it up within 24 hours.
- The runner takes one job at a time. A job that is cancelled (a new push to its pull request)
  leaves its lab running, in whatever state its tests had put it. The next lab job takes it down
  before it starts its own, unless `SUSSUS_LAB_KEEP=1` is set.
- The lab leaves images behind. Clean up now and then with `sudo -u ghrunner docker image
  prune`, or `docker system df` to see the space used.
- The runner updates itself.
- The lab's own gotchas apply here too (`CLAUDE.md`, "Gotchas"), for example the pinned
  `nofile` limits under Debian's `docker.io`. Under Ubuntu 26.04's `docker.io` the limit is
  2^31, even for build steps: Debian 8's `apt-get update` in `lab/ssh/legacy` spun at 100% CPU
  until the lab's 900 s start-up limit ran out, until its Dockerfile lowered the limit for that
  step.
- The first run builds every lab image. A build that stops progressing shows up only as
  "timed out after 900 seconds" in the job log. To see where it is stuck, build by hand as
  `ghrunner` in `~/actions-runner/_work/Sussus/Sussus/lab`:
  `docker compose -f docker-compose.yml $(printf -- '-f %s ' compose.d/*.yml) build --progress=plain`.

## 6. Stop or remove it

- Pause: `sudo ./svc.sh stop`, or delete `LAB_RUNNER` so jobs go to GitHub again.
- Remove:
  1. Run `sudo ./svc.sh stop` and `sudo ./svc.sh uninstall`.
  2. On GitHub, under **Settings → Actions → Runners**, choose the runner, then **Remove**,
     and run the command GitHub shows there as `ghrunner`.
  3. Delete `LAB_RUNNER`.
  4. Optionally run `sudo userdel -r ghrunner`.

## Sources (read 2026-12-07)

- GitHub, "Adding self-hosted runners": the Settings path, the one-hour token, "Listening for
  Jobs", and the private-repository recommendation.
- GitHub, "Configuring the self-hosted runner application as a service": `svc.sh
  install/start/status/stop/uninstall`, systemd.
- GitHub, "Self-hosted runners" reference: queueing (60 s re-queue, failure after 24 h) and
  automatic updates.
- GitHub, "Contexts": `runner.environment` is `github-hosted` or `self-hosted`.
- Microsoft, "Use systemd to manage Linux services with WSL" and "Advanced settings
  configuration in WSL": `[boot] systemd=true`, `instanceIdleTimeout`, and the note that
  systemd does not keep WSL alive.

Not in those pages, so not verified: the default labels a Linux runner gets (shown on the
Runners page after registration) and how Actions bills self-hosted runners.
