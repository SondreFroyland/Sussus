# Authenticated SSH: network devices (design note)

Status: **proposed**, 2026-12-29. Nothing is built. Section 11 has the questions for the owner. Three of
them need a clear yes before anything is built: the exact commands (3.2), the changed rule texts (3.4) and how
the FortiGate part is to be tried (section 8).

This note proposes that Sussus logs in to two kinds of network devices, **MikroTik routers (RouterOS)** and
**FortiGate firewalls (FortiOS)**, reads the version, and says which known flaws that version has. It builds on
`docs/ssh-auth-scanning.md`, where network devices are a non-goal today.

"Measured" means tried on 2026-12-29 on RouterOS 6.49.10, 6.49.24, 7.24.8 and 7.25.3 as virtual routers (MikroTik's
own image for virtual machines), or counted in the real records of NVD, the CVE List, CISA's catalogue of
exploited flaws (KEV) and endoflife.date. **Nothing has been tried on a FortiGate.** What the note says about it comes
from Fortinet's documentation. Section 10 lists what was not checked.

## 1. Why

Routers and firewalls stand between the customer and the internet, and are attacked there. CISA's catalogue has 34
exploited flaws in Fortinet's products, 19 of them added since the start of 2025. MikroTik has five, and three of
those were added in September 2026. One of the three lets anyone who reaches the router's SSH port run commands
without logging in (CVE-2026-67279).

Sussus can say little about them today. The two virtual routers were scanned with the present version and the real
records:

| Router | What Sussus reported about its version |
|---|---|
| RouterOS 7.25.3 | nothing. The router's FTP service gives the version in its greeting, and Sussus shows that text, but compares it with nothing. The web page is not recognised as RouterOS |
| RouterOS 6.49.24, the newest of version 6 | four guesses (`possible`), one of them Critical. Three come from records that say "before 7.6" and the like, and do not say whether version 6 is affected; the fourth names no version at all |

A router with RouterOS 7.23.3 has the three exploited flaws, and today's scan would not say so. A FortiGate shows no
version to someone who is not logged in, so there Sussus can only give the product's name.

With the version known, the data Sussus already downloads gives this (measured with the code that judges installed
programs on Windows, after the change in 4.1):

| Version | Known flaws | Of them exploited |
|---|---|---|
| RouterOS 7.23.3 | 13 | 3 |
| RouterOS 7.24.8, the newest long-term release | 1 | 0 |
| RouterOS 7.25.3, the newest release | 0 | 0 |
| FortiOS 7.0.12 | 101 | 9 |
| FortiOS 7.4.4 | 67 | 5 |
| FortiOS 7.4.9 | 20 | 2 |
| FortiOS 7.6.7 | 10 | 0 |

## 2. What is added

- **A login to a device that the engagement file names, with its kind** (3.1). One login per scan, as for other hosts.
- **Three commands for RouterOS and one for FortiOS** (3.2). Each reads one value. The configuration is never read.
- **Four findings** (section 5): the version lacks fixes, no fix exists yet for an exploited flaw, the version is out
  of support, and the router itself says that it has been compromised.
- **RouterOS versions without a login** (section 6), from what the router shows to everyone.
- **No new data source.** One more field is read from the CVE List (4.3).

Not included: settings of any kind (open services, passwords, firewall rules), Fortinet's other products, other
vendors, and any change on the device.

## 3. Login and commands

### 3.1 The engagement file names the kind of device

```yaml
ssh:
  level: inventory
  targets:
    - hosts: [192.0.2.1]
      system: routeros        # or: fortios. Left out for computers
      user: sussus
      credential: network
      host_keys: ["ssh-ed25519 AAAA..."]
```

`system` is new. It has to be written because a FortiGate cannot be recognised before the login: its SSH server
gives itself a random name on purpose, as Nmap's own signature file notes. For RouterOS the name is always `ROSSSH`
(measured), and Sussus uses that as a check in both directions:

- The file says `routeros`, and the server has another name: **no login**. The credential is not sent.
- The server is called `ROSSSH`, and the file does not say `routeros`: **no login**. Today Sussus logs in there and
  sends its first two Linux commands. They do no harm, but the router's log shows an error for each.

Both become a coverage gap with its own text. For `fortios` the first command is the check: if the answer is not a
FortiOS version, nothing more is sent.

The account `admin` is refused for a device unless the entry has `allow_root_login: true`, as `root` is on Linux.
It is the factory account with every right on both systems.

### 3.2 The commands (level `inventory`)

| Id | Command, exactly | Answer | Why |
|---|---|---|---|
| `ros-version` | `:put [/system resource get version]` | `7.25.3`, `6.49.24 (long-term)` | the version |
| `ros-channel` | `:put [/system package update get channel]` | `stable` | which releases the router is set to follow, and so which one to advise |
| `ros-flagged` | `:put [/system device-mode get flagged]` | `false`; empty on version 6 | the router's own mark that it has been compromised (5.4) |
| `fos-version` | `get system status \| grep '^Version:'` | `Version: FortiGate-200E v7.4.4,build2662,240514 (GA.F)` | model, version and build |

`:put` only prints. `get` reads one value. (The backslash belongs to the table, not to the command.) The answers for
RouterOS are measured. The FortiOS answer is from Fortinet's own explanation of the command, and the filter is in
Fortinet's administration guide.

Reasons for this exact form:

- **One value each.** `/system resource print` works too, but gives twenty lines. FortiOS' `get system status` also
  prints the serial number and the device's name; with the filter they never leave the device. The filter also
  avoids the pause FortiOS makes after each page of output.
- **The answer decides, never the exit status.** On RouterOS 7 a command that does not exist can end with status 0,
  and on version 6 a refused command can end with status 0 and no text (measured). So an answer counts only when a
  whole line has the expected form. `ros-flagged` is therefore never read as "no" when the answer is empty.
- **Only parsed values are stored**: version, channel, the mark, model, build. No other text from the device.

Never run: `/export`, `show`, `get system config`, `diagnose`, `execute`, anything that asks the internet (such as
RouterOS' check for updates), and anything that reads a serial number, a name, users or the log.

### 3.3 What the account can do

RouterOS: a group with the rights `read` and `ssh` is enough for the three commands. It cannot change anything,
restart the router or fetch files (measured). **It can read the configuration**, without the passwords in it, as well
as the users and the log. RouterOS has no smaller right. Sussus does not use this, but whoever gets hold of the key
can, and the guide says so.

FortiOS: a profile where only the switch for `get` commands is on. All five such switches are off in a new profile
(since 7.4.2, by Fortinet's documentation). Which other right the command needs is not documented, and has to be
tried (section 8).

Each login leaves lines in the device's log.

### 3.4 Rule texts

**Rule 3** in `ARCHITECTURE.md` section 2 stands as written. It already asks for a named host, account and credential,
one login per scan, and read-only commands from a fixed, reviewed table.

**`docs/ssh-auth-scanning.md`, non-goals.** Today: "Network devices (Cisco IOS and similar have no POSIX shell),
databases." Proposed:

> Network devices, except the kinds in `docs/ssh-network-devices.md`, by SSH and with its commands only: no SNMP, no
> vendor API, no WinBox, and never the device's configuration. Databases.

**`ARCHITECTURE.md` section 5, "Authenticated SSH"**, gains:

> A network device gets a login only when the engagement file says which kind it is (`system`), and only commands
> marked for that kind. No other server gets those. A server that calls itself RouterOS gets no login without it.

## 4. The data and the judgement

The code that judges installed programs on Windows (`matching/program_*.py`) does most of the work as it is. It was
run on the 420 or so real records about the two systems, and needs these changes.

### 4.1 NVD's rows about operating systems

The code skips NVD's rows about operating systems, because Windows programs never need them. RouterOS and FortiOS are
filed as operating systems. Without those rows RouterOS had 12 flaws in the first sample instead of 85. A switch per
program is enough.

### 4.2 RouterOS has two version lines that both get fixes

Version 6 (6.49.24) is still maintained beside version 7. Many records say only "before 7.24". For a version 6 router
that proves nothing: the part can be missing there, or fixed in a 6.49 release that the record does not mention.

Rule: a flaw counts for version 6 only when a record names version 6. CERT Polska's records do, for every flaw from
September 2026. The other flaws are listed in the report as not decided, never as a finding. For 6.49.24 that leaves
one flaw (CVE-2026-67280, fixed in 7.25 only) and eight undecided.

The rule also applies to the ordinary version matches, so the wrong guesses in section 1 go away.

### 4.3 FortiOS: the row is not enough

Fortinet's records say which release was the **last** with the flaw: "7.4.0 to 7.4.12". Two mistakes are easy to make.

- **"Fixed in 7.4.13" does not follow.** CVE-2025-62675 has that row and was never fixed in 7.4: the fix came in 7.6.5.
  Fortinet writes this in another field of the same record, `solutions`: "Upgrade to FortiOS version 7.6.5 or above".
  In 269 of 687 rows there is no fix in the line.
- **NVD cannot be waited for.** Of the flaws Fortinet published in November and December 2026, the ones looked at were
  still unjudged in NVD at the end of December, one with a score of 9.3 (CVE-2026-126253, seven weeks old). With NVD
  alone, FortiOS 7.6.7 has no known flaw. With the CVE List it has ten.

So the reader of the CVE List keeps `solutions` for Fortinet's records. It has a fixed form ("Upgrade to FortiOS version
X or above", "Upgrade to upcoming FortiOS version X or above", "Migrate to a fixed release"), and was readable in 159 of
the 160 records since 2022 in the first sample. A record without it is judged by its rows, and a flaw whose fix is not
known in the line is `possible` for releases after the last one named. The price is one full read of the CVE List at the
first `db sync` after the update.

### 4.4 Which release to advise

- **RouterOS**: the newest release of the channel the router is set to, by endoflife.date (`stable` or `long-term`), and
  never one that lacks a fix which the other has without saying so. On version 6 with a flaw that only 7 fixes, the
  text says that the next step is version 7, which is a larger change.
- **FortiOS**: the lowest release in the same line with every fix. If the line lacks some, the text names how many, and
  the next line that has them. It reminds the reader that Fortinet asks for a given order of upgrades, and that older
  models cannot run every line.

### 4.5 Not judged

The report says that the version was read but not compared for:

- test versions of RouterOS (`7.26beta3`, `rc`);
- FortiOS builds that are not marked `GA`. Fortinet makes special builds with single fixes for customers;
- the FortiGate 6000 and 7000 series, whose FortiOS has records of its own;
- a FortiOS or RouterOS line that neither the records nor endoflife.date knows.

## 5. Findings

One finding per device and kind, as for installed programs: severity, EPSS and the mark for exploited flaws are set the
same way, and one more exploited flaw makes it a new finding.

| Id | When | Confidence |
|---|---|---|
| `device-outdated` | a later release fixes known flaws of this version | confirmed |
| `device-no-update` | an exploited flaw has no fix that the data knows of | confirmed |
| `device-eol` | the version line is out of support | confirmed |
| `device-flagged` | the router says that it has been compromised | confirmed |

5.1 **`device-outdated`** names the version, the number of flaws, the exploited ones, the release to install, and what
is left after it. It says that Sussus does not know which parts of the device are in use: many FortiOS flaws need a
feature such as SSL VPN to be on.

5.2 **`device-no-update`** says what is known to help until a fix comes: keep the management ports closed to all but
the administrators.

5.3 **`device-eol`** is for FortiOS, by Fortinet's dates (7.2 ended on 2026-09-30), and for RouterOS 5 and older. A
RouterOS 7 line ends when the next one comes. That is not a finding of its own; `device-outdated` covers it.

5.4 **`device-flagged`**, Critical. RouterOS checks its own configuration at start-up for known signs of an attack. When
it finds some, it turns them off and sets this mark. The text follows CERT Polska's advice: isolate the router, save
its log and configuration **before** a reset, do not clear the mark first, change every password and key. The mark
being absent proves nothing, and the report says "no mark", never "not compromised".

**Report.** A table "Network devices": address, kind, model, version, channel, support, what is lacking, and what was not
decided. A device that could not be read is a coverage gap. The section "What to do" gets the actions.

**Comparing scans, `sussus watch` and scheduled scans** treat a device as they treat an installed program: a finding
closes only when a later login read the version, and a flaw that is published after the scan is told without a new
scan.

## 6. RouterOS without a login

This needs no new permission, because the scan already gets these answers:

- The FTP greeting: `220 MikroTik FTP server (MikroTik 7.25.3) ready`. FTP is on by default (measured on both lines).
- The web page of version 7, which has no version. It is recognised by name.

The version is then compared like that of any other program behind a port, and gives `possible` findings by the rule in
4.2. A login on the same router answers them.

## 7. The account guides

One per brand, in the same form as `docs/ssh-scan-account.md`. For RouterOS, tried as written here:

```
/user group add name=sussus policy=read,ssh
/user add name=sussus group=sussus address=192.0.2.10/32 password=<long and random>
/user ssh-keys import public-key-file=sussus.pub user=sussus
```

- `address` limits the account to the scanner.
- **Version 7: an Ed25519 key.** Older releases of 7 check RSA keys wrongly (CVE-2026-67276).
- **Version 6: an RSA key.** It takes no other kind that is still in use, and imports an Ed25519 key without an error and
  without result (measured). The guide lets the reader check with `/user ssh-keys print`.
- On version 7 the account's password stops working once it has a key.
- **Do not open SSH towards the internet for this.** On a version with CVE-2026-67279, whoever reaches the port can run
  commands. The guide starts with who may reach the port, and only then makes the account.

For FortiOS the guide is written when the commands have been tried. From the documentation: a profile of its own, `set
cli-get enable`, `trusthost1` with the scanner's address, `ssh-public-key1`, and SSH allowed on the inside interface only.

## 8. Tests

**MikroTik** can be tried in full. The four recordings from the virtual routers go into the unit tests. The weekly check
starts MikroTik's own images on GitHub's machines, makes the account with the guide's commands, scans, and compares
the version. It has an old image too, so that there is always something to find. The images are downloaded from
MikroTik each time and are never in the repository.

**The lab** gets one SYNTHETIC router, as it has a synthetic Windows host: an SSH server called `ROSSSH` that answers the
three commands and fails the test on anything else. A real image needs about 70 seconds to start without hardware
support, and the lab job is long enough.

**FortiGate** has no image that can be downloaded without an account with Fortinet. Three ways, in order of preference:

- (a) The owner makes a free Fortinet account and runs their trial machine at home, or sends the image's
  output of the guide's commands and the one command. Whether the trial's terms allow this is for the owner to read.
- (b) The owner logs in to a FortiGate they are allowed to use, runs the one command, and sends the line it prints.
  That proves the parser and the rights of the profile, not Sussus' own login.
- (c) Wait with FortiGate until there is one to try.

It is not merged on documentation alone.

## 9. Phases

| Phase | Content | Done when |
|---|---|---|
| N1 | RouterOS: versions without a login, `system`, the three commands, the judgement, findings, report, comparison, `watch`, the web form, account guide, lab, weekly check | the weekly check finds the right version and flaws on an old and a new image of both lines |
| N2 | FortiOS: `solutions`, the command, the rest of the same | one of the ways in section 8 has given a real answer |

Each phase is one pull request. Another brand later is a new row in the tables of this note, with commands the owner
approves, and one pull request.

## 10. Not verified

- Anything on a FortiGate: the login, the command through SSH without a terminal, the rights it needs, several virtual
  domains, a login notice that must be accepted, and how the version line looks before 7.2.
- RouterOS on real hardware, and with a login through RADIUS.
- A router that carries the mark `flagged`. That `true` is the answer then is an assumption from `false`.
- RouterOS set to the channels `testing` or `development`, and test versions.
- Whether the records name every flaw that MikroTik has fixed. RouterOS 7.25.3 itself lists 7.24.4, 7.23.7 and 6.49.22 as
  the oldest releases it holds for secure, which is one later than the records ask for.
- Fortinet's notices were compared with the CVE List for ten flaws only, all from October to December 2026. All ten were
  there.

## 11. Questions for the owner

1. **The commands in 3.2.** May Sussus run exactly these three on RouterOS and this one on FortiOS? (Needs your yes.)
2. **The rule texts in 3.4.** Two texts change, rule 3 does not. (Needs your yes.)
3. **How is FortiGate to be tried** (section 8)? Recommended: (a), else (b). MikroTik does not wait for it.
4. **Must the file say what kind of device it is?** Recommended: yes, also for RouterOS, which could be recognised.
   A login to the customer's router should never come from an entry that was meant for a server.
5. **Another way in than SSH?** Both have a web interface for programs, and both can answer SNMP. Those need a new kind
   of login in Sussus and a changed rule 3, and SNMP often runs without encryption. Recommended: SSH only.
6. **`device-flagged` as Critical?** It is the device's own word that someone has been in. Recommended: yes.
7. **Which brands do your customers have?** Without an answer the order is MikroTik, then FortiGate.
