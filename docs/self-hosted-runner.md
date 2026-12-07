# Running the lab job on a self-hosted runner in WSL

The `lab` job (`.github/workflows/lab.yml`, 35-50 minutes) can run on the owner's own PC instead
of on GitHub's runners, so it does not use the account's Actions minutes. This guide sets up a
GitHub Actions runner in WSL2 Debian, the same distribution the lab already runs in
(`CLAUDE.md`, "Commands").

The GitHub and WSL facts below were read from GitHub's and Microsoft's documentation on
2026-12-07 (sources at the end). **None of the steps have been run on the owner's PC yet.**

## 0. Before you start

- Repository: **private**. GitHub recommends self-hosted runners for private repositories only,
  because on a public repository a fork's pull request could run code on your machine.
- The runner runs whatever a workflow in this repository says, as its own Linux user, with
  Docker access. Docker access amounts to root inside WSL. Only you push to the repository, so
  that is your own code. Do not add collaborators while the runner is registered without
  thinking about this.
- `lab.yml` skips two steps on a self-hosted runner (`runner.environment != 'github-hosted'`):
  the AppArmor `sysctl` and the disk cleanup that deletes toolchains. Nothing in the workflow
  changes your machine outside the runner's work folder and Docker.
- Only the lab moves. `quality` and `package` stay on GitHub. They are short, and `quality`
  installs system packages with sudo.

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

## 2. A user for the runner, with Docker access

In Debian:

```sh
sudo useradd --create-home --shell /bin/bash ghrunner
sudo usermod -aG docker ghrunner
sudo -u ghrunner docker ps          # must work without sudo
sudo -u ghrunner df -h ~ghrunner    # the lab's images take tens of GB
```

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

   Then check that it connects by running `./run.sh` once. It should print
   "Connected to GitHub" and then "Listening for Jobs". Stop it with Ctrl+C. Then `exit`
   back to your own user.

## 4. Run it as a service

From your own user in Debian:

```sh
cd ~ghrunner/actions-runner
sudo ./svc.sh install ghrunner
sudo ./svc.sh start
sudo ./svc.sh status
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
variable to go back to GitHub's runners.

Test it with **Actions → Lab → Run workflow**. While it runs, `docker ps` in Debian shows the
lab containers.

Notes:

- If the PC is off or WSL is stopped, the job waits in the queue. GitHub fails it if no runner
  picks it up within 24 hours.
- The runner takes one job at a time.
- The lab leaves images behind. Clean up now and then with `sudo -u ghrunner docker image
  prune`, or `docker system df` to see the space used.
- The runner updates itself.
- The lab's own gotchas apply here too (`CLAUDE.md`, "Gotchas"), for example the pinned
  `nofile` limits under Debian's `docker.io`. The lab tests have passed in this WSL before.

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
