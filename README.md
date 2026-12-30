# linpersist

[![CI](https://github.com/javierDAW/linPersist/actions/workflows/ci.yml/badge.svg)](https://github.com/javierDAW/linPersist/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Find the one host in your Linux fleet that starts something the others don't.**

linpersist collects everything that makes a Linux system run code on its own:
cron, systemd, SSH keys, PAM, sudoers, `ld.so.preload`, udev and more. A small
static binary runs once per host and writes one JSON line per artifact. A second
binary compares the whole fleet and shows you what is rare or suspicious.

![Six hosts stacked by artifact hash: 15,122 records reduce to two hashes that exist on a single host](docs/img/fleet-stack.svg)

## Why stack hashes

An attacker's cron file can have a plausible name and plausible content, so a
content rule misses it. It is still the only one of its kind in the fleet.
linpersist normalizes each artifact (spacing, comments, option order) and hashes
it, so equivalent files on different hosts get the same hash. What appears on
one host only is a short list you can read.

Rarity alone is not enough on a host with a unique role, so the agent also
records facts, called signals: the target is under `/tmp`, no package owns it, a
packaged file was modified, a file changed this week. Declarative rules turn
signals into findings.

## Quick start

You need Go 1.26 or later. The agent runs on Linux 3.2 or later (amd64, arm64,
386 and armv7).

```sh
git clone https://github.com/javierDAW/linPersist.git
cd linPersist
make build-all

# On each host, as root to see everything
sudo ./dist/linpersist-linux-amd64 --include-hostname > web-01.ndjson

# On your machine, with every file in one directory
./dist/linpersist-report-linux-amd64 -i fleet/ -o report.html
```

Signed binaries are on the
[releases page](https://github.com/javierDAW/linPersist/releases). The latest
one, v0.5.0, is older than what this page describes: build from source to get
the current version.

## How it works

![Hosts run the agent once, NDJSON files go to one directory, and the report or DuckDB reads them](docs/img/pipeline.svg)

The agent only reads. It makes no network connections, leaves nothing running
and writes only to standard output or to the file you name with `--output`. It
decides nothing: rules are applied later, on your machine.

![A cron line running timeout 30 bash on a script in /var/tmp is resolved to the script, gets three signals and matches a high severity rule](docs/img/detection-flow.svg)

Wrappers do not hide the payload. For `timeout 30 bash /var/tmp/.cache/sync.sh`
the agent records the script, not the packaged `timeout`.

## Reading the report

The report has three modes:

| Mode | Command | Use it to |
|---|---|---|
| Fleet | `linpersist-report -i fleet/ -o report.html` | start the hunt |
| One host | `linpersist-report -i fleet/ --host web-04 -o web-04.html` | look closely at a candidate |
| Diff | `linpersist-report -diff before.ndjson -i after.ndjson` | see what changed between two collections |

Add `-format text` to any of them to read it in a terminal. The HTML is a single
file with no external resources.

These are rows from the run shown at the top, shortened to fit:

```
severity  host    site_class   locus                      exec_target              rule
critical  web-04  passwd.user  /etc/passwd                /bin/bash                second_uid_zero_account
high      web-04  cron.d       /etc/cron.d/cache-refresh  /var/tmp/.cache/sync.sh  payload_under_tmp_via_persistence
high      web-01  udev         …/90-console-setup.rules   …/cached_setup_font.sh   udev_run_with_non_package
```

The third row is a false alarm: Ubuntu's `console-setup` generates that script,
so no package owns it. It repeats on all six hosts, which is how you recognize it.

**Suggested order:**

1. **Header warnings and Q10.** They show hosts where a module failed, package
   data was missing or coverage is thinner than on the rest. On those, "no
   findings" does not mean clean. With `--expected-hosts roster.txt` you also
   see the hosts that sent nothing.
2. **Q7, the rule matches,** sorted by severity.
3. **Q1, the hashes seen on one host.** "Actionable" rows also have a suspicious
   signal. "Informational" ones are only rare.

[`docs/report.md`](docs/report.md) explains every tab.

### Larger fleets

The Go report keeps the fleet in memory. DuckDB runs the same twelve queries and
suits larger fleets, or your own SQL:

```sh
./tools/ingest.sh fleet/                        # the twelve queries
./tools/ingest.sh -q my-queries.sql fleet/      # your own
./tools/ingest.sh -d fleet.duckdb fleet/        # keep the database
```

| 1,000 hosts, 1.1 million records | Time | Memory |
|---|---:|---:|
| `linpersist-report` | 22 s | 3.9 GB |
| DuckDB | 7 s | 2.0 GB |

Plan on about 1,000 hosts as the limit for the Go report. The method is in
[`docs/benchmarks.md`](docs/benchmarks.md).

## What it covers

31 modules, 66 kinds of artifact, 30 MITRE ATT&CK techniques and sub-techniques,
70 rules.

| Area | What it reads |
|---|---|
| Scheduled jobs | cron, anacron, `at`, systemd timers, incron |
| Services and boot | systemd units, drop-ins, generators, `system.conf`, tmpfiles, sysusers and linger; SysV init, `rc.local`, xinetd, GRUB, initramfs hooks |
| Accounts and access | passwd, shadow, group, sudoers, sudo plugins, PAM, polkit, `nsswitch.conf` |
| SSH | `authorized_keys` (also relocated and of service accounts), `sshd_config`, `sshrc` |
| Shells and sessions | system and per-user profiles, `trap`, MOTD scripts, XDG autostart, `Xsession.d`, `environment.d` |
| Libraries and kernel | `ld.so.preload`, `ld.so.conf`, module loading and `modprobe.d` |
| Events | udev, network dispatchers, D-Bus services, logrotate, mail aliases, git `core.hooksPath` |
| Packages | apt and yum repositories, package manager hooks, dpkg maintainer scripts |
| Applications and cloud | web shells in document roots, Python startup hooks, `php.ini`, cloud-init, Kubernetes static pods |
| Privileges and hiding | setuid, setgid and file capabilities; mounts that cover persistence directories or a process in `/proc` |

Ownership and integrity checks use the dpkg, rpm, apk, pacman or portage
database. The full list of paths is in [`matrix.yaml`](matrix.yaml), and
`make audit` fails if it does not match the code.

## How it was tested

![Lab results per distribution: 512 of 512 applicable implants gave the expected signals and clean images raised no alerts](docs/img/lab-validation.svg)

December 2026: 76 harmless implants, each in its own container, on seven
distributions. The remaining 20 combinations do not apply, such as an apt hook
on RHEL.

- **A signal is not always an alert.** Some cases are meant to leave a lead for
  the analyst rather than match a rule. One imitates a legitimate service and is
  expected to leave no signal at all.
- **These are containers.** They run no systemd and share the host's kernel. The
  lab with booted systems has not been repeated on this version.
- **It has not run on a production fleet.** Expect false alarms from software the
  lab does not have, and measure them before you rely on severity alone.

CI also runs the unit tests, builds both binaries for the four architectures and
checks that the Go and SQL queries give the same results.

## What it cannot tell you

- **Whether something is malicious.** An unpackaged binary may be a vendor's
  installer. The analyst decides.
- **What only lives in memory.** It reads files and a snapshot of `/proc`. It
  does not look for injected code, kernel rootkits or firmware implants, and a
  rootkit that hides files hides them from linpersist too.
- **That a package is trustworthy.** A trojaned package installed from a
  poisoned repository counts as owned and intact.
- **That a common file is safe.** An implant baked into your golden image is on
  every host, so it is not rare. Compare with a known clean image.
- **Much about a one-of-a-kind host.** With no peers, everything on it is rare.
  Compare it with an earlier collection of itself.

Use it next to an EDR, not instead of one. The full scope is in
[`docs/scope.md`](docs/scope.md).

## Footprint and privacy

Measured on Ubuntu 24.04: about 1.4 seconds, 80 MB of memory and 2.8 MB of
output for 2,559 records. The binary is about 5 MB. Without root it still runs,
but sees less.

- **Never written:** password hashes and SSH public key blobs. You get a status
  or a digest instead.
- **Hostname:** only its hash, unless you pass `--include-hostname`.
- **Written as they are:** account names, home paths, the comments in
  `authorized_keys` and the first 256 characters of most artifacts. Those can
  contain secrets that someone left in a cron line, so treat the output as
  sensitive.

## Documentation

| Read | For |
|---|---|
| [`docs/deployment.md`](docs/deployment.md) | running it across a fleet |
| [`docs/client-runbook.md`](docs/client-runbook.md) | a consulting engagement from start to end |
| [`docs/report.md`](docs/report.md) | the report, tab by tab |
| [`docs/stacking-cookbook.md`](docs/stacking-cookbook.md) | the twelve queries and their usual false alarms |
| [`docs/schema-v1.md`](docs/schema-v1.md) | every field and signal in the output |
| [`docs/normalization-rules.md`](docs/normalization-rules.md) | how content is normalized before hashing |
| [`docs/adr/`](docs/adr) | why it is designed this way |
| [`CHANGELOG.md`](CHANGELOG.md) | what changed |

## Contributing

`make all` runs the main CI checks: lint, tests, coverage audit and that the SQL
matches the rules.

**A new rule.** Add it to
[`internal/detections/detections.yaml`](internal/detections/detections.yaml),
whose header documents the format. Run `make detgen` to update the SQL, then
`make all`.

**A new module.** Implement `core.Module`, register it in
[`internal/modset/modset.go`](internal/modset/modset.go), describe it in
`matrix.yaml`, copy that file to `cmd/linpersist-report/assets/`, and add tests.
ADR-0001 and ADR-0002 explain the contract.

## License

Apache-2.0. See [LICENSE](LICENSE). Copyright (c) 2026 Jarmi (jarmidaw).
