# hardening-cis-checklist

English | [Español](README.es.md)

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Ubuntu 24.04](https://img.shields.io/badge/Ubuntu-24.04%20LTS-E95420.svg)](https://documentation.ubuntu.com/server/)
[![CIS Benchmark](https://img.shields.io/badge/CIS-Ubuntu%2024.04%20%2B%20Docker-262626.svg)](https://www.cisecurity.org/cis-benchmarks)
[![shellcheck](https://github.com/MihaiGabrielLaudoiu/hardening-cis-checklist/actions/workflows/lint.yml/badge.svg)](https://github.com/MihaiGabrielLaudoiu/hardening-cis-checklist/actions/workflows/lint.yml)

## What is this?

A generic hardening checklist for **Ubuntu Server 24.04 LTS running Docker**, in seven areas (accounts and SSH, network and
firewall, services, kernel and sysctl, logging and auditing, updates, Docker containers), plus a **read-only script**
([`check.sh`](check.sh)) that anyone can run on their own server and that prints `PASS` / `FAIL` per check.

Each item states what to check, the read-only command, the expected result, why it matters and the matching CIS section
(number and short title only).

## Why

Hardening is easier to keep up when it is a list you can run, not a document you read once. The script turns the list into a
repeatable measurement: run it, decide per item whether to fix, accept (and write down why) or defer, run it again.

## How to use it

1. Read the area you care about in [`docs/checklist.md`](docs/checklist.md) ([español](docs/checklist.es.md)).
2. Run the script on a host you administer:

   ```bash
   ./check.sh                 # all checks; sudo-only ones are skipped if sudo -n is unavailable
   ./check.sh --no-sudo       # run as a normal user, root-only checks become SKIP
   ./check.sh --json          # one JSON object per line, for a SIEM or a dashboard
   ssh admin@host 'bash -s' < check.sh    # run remotely without copying the file
   ```

3. Decide per item: fix, accept (write the reason) or defer.

The script **changes nothing**: no installs, no restarts, no writes. It reads `sshd -T`, `ufw status`, `sysctl`, `dpkg`,
`systemctl is-active`, `aa-status` and `docker inspect`. Checks that need root are marked `[sudo]` in the output and use
`sudo -n` (non-interactive). Docker checks need the `docker` group or sudo. Some results depend on the host's role: for
example IP forwarding is expected to be on for a Docker host, so a `FAIL` there can be a justified exception.

```mermaid
flowchart LR
  B["CIS Benchmark<br/>(section + title only)"] --> C["Checklist<br/>docs/checklist.md"]
  C --> S["check.sh<br/>read-only"]
  S --> R["PASS / FAIL<br/>per item"]
  R --> D{"Decision"}
  D -->|"fix"| F["Change on the host"]
  D -->|"accept"| A["Documented exception"]
  D -->|"defer"| P["Backlog"]
  F --> S
```

## My own use of it

I run this checklist against my homelab. I do **not** publish the concrete results: a list of the controls a live server
does not meet is a reconnaissance map, so findings stay private until they are remediated. The remediation plan is built
around a Wazuh lab (agent, file-integrity monitoring, auditd rules, alerting) used to verify each change before and after.
Once the work is done, a summary of what changed may be published.

## What is not here

- **CIS text.** The benchmarks are copyrighted. This repository cites section **numbers and short titles** only. Get the
  documents (free with registration) at <https://www.cisecurity.org/cis-benchmarks>. Numbering follows CIS Ubuntu Linux 24.04
  LTS v1.0.0 and the Docker Benchmark test IDs used by [docker-bench-security](https://github.com/docker/docker-bench-security);
  it can shift in other versions, so check against the version you hold.
- **Server details and results** of any real host.

## Related documentation

- Ubuntu Server documentation: <https://documentation.ubuntu.com/server/>
- Ubuntu security overview: <https://ubuntu.com/security>
- Ubuntu UFW guide: <https://help.ubuntu.com/community/UFW>
- Docker security: <https://docs.docker.com/engine/security/>

## Files

| File | Purpose |
|---|---|
| `docs/checklist.md`, `docs/checklist.es.md` | The checklist (EN, ES) |
| `check.sh` | Read-only verification script |
| `.github/workflows/lint.yml` | ShellCheck on every push |
| `SECURITY.md` | How to report a problem |

## License

Documentation and script: [AGPL-3.0](LICENSE). The CIS Benchmarks belong to the Center for Internet Security and are not
reproduced here.
