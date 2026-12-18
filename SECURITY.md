# Security policy

This repository is documentation plus a read-only shell script. It contains no credentials, no addresses and no
server-specific data.

- Found something sensitive that slipped in, or a check that could change system state? Open a private report through
  GitHub: **Security** tab → **Report a vulnerability**.
- Wrong or outdated guidance (a CIS section number, a command)? A normal issue or pull request is fine.
- `check.sh` is read-only by design. A pull request that makes it write, install, restart or delete anything will be rejected.
