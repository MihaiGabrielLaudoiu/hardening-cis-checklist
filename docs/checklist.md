# Checklist: Ubuntu Server 24.04 + Docker

English | [Español](checklist.es.md)

Every row has the same shape: **what to check**, a **read-only command**, the **expected result**, **why it matters**, the
**CIS reference** (section number and short title only; the benchmark text is not reproduced). Record the result for your own host next to each row.

- CIS Ubuntu Linux 24.04 LTS Benchmark: section numbers follow v1.0.0. Docker Benchmark: section numbers follow the current docker-bench-security test IDs (v1.6 line). Numbering can shift between benchmark versions; check against the version you hold.
- Commands marked `sudo` only read state (`sshd -T`, `ufw status`, `aa-status`, `cat`). Nothing is changed.
- The `ID` column matches the ID printed by [`check.sh`](../check.sh).

## 1. Accounts and SSH

| ID | What to check | Command (read-only) | Expected | Why it matters | CIS |
|---|---|---|---|---|---|---|
| A01 | Root cannot log in over SSH | `sudo sshd -T \| grep -i permitrootlogin` | `no` | A shared, well-known account is the first brute-force target | 5.1.20 sshd PermitRootLogin |
| A02 | SSH password login is off | `sudo sshd -T \| grep -i passwordauthentication` | `no` | Removes password guessing against SSH | (5.1 SSH server, site policy) |
| A03 | Empty passwords are refused | `sudo sshd -T \| grep -i permitemptypasswords` | `no` | An empty password makes any login trivial | 5.1.19 sshd PermitEmptyPasswords |
| A04 | X11 forwarding is off | `sudo sshd -T \| grep -i x11forwarding` | `no` | Headless server: it only widens the attack surface | 5.1.8 sshd DisableForwarding |
| A05 | Host-based authentication is off | `sudo sshd -T \| grep -i hostbasedauthentication` | `no` | Trusts the client host instead of the user | 5.1.10 sshd HostbasedAuthentication |
| A06 | Few authentication attempts per connection | `sudo sshd -T \| grep -i maxauthtries` | `<= 4` | Slows down online guessing | 5.1.16 sshd MaxAuthTries |
| A07 | Idle sessions are dropped | `sudo sshd -T \| grep -i clientalive` | interval `> 0` | Forgotten sessions do not stay open for days | 5.1.7 sshd ClientAliveInterval and ClientAliveCountMax |
| A08 | SSH logs at INFO or VERBOSE | `sudo sshd -T \| grep -i loglevel` | `info` or `verbose` | Needed to reconstruct who logged in and with which key | 5.1.14 sshd LogLevel |
| A09 | `sshd_config` is owned by root and not group/world-writable | `stat -c '%a %U' /etc/ssh/sshd_config` | `600`, `root` | Prevents tampering with the daemon configuration | 5.1.1 Permissions on sshd_config |
| A10 | root is the only UID 0 account | `awk -F: '$3==0' /etc/passwd` | one line, `root` | A second UID 0 is a hidden root | 5.4.2.1 root is the only UID 0 account |
| A11 | `sudo` allocates a pty | `sudo grep -r use_pty /etc/sudoers /etc/sudoers.d` | `Defaults use_pty` | Stops a background process from hijacking the privileged session | 5.2.2 sudo commands use pty |
| A12 | `sudo` has its own log file | `sudo grep -r logfile /etc/sudoers /etc/sudoers.d` | `Defaults logfile=...` | A separate trail that survives a journal wipe | 5.2.3 sudo log file exists |
| A13 | Password quality library is installed | `dpkg -s libpam-pwquality` | installed | Enforces length and complexity for local passwords | 5.3.1.3 libpam-pwquality installed |
| A14 | Passwords are hashed with yescrypt or SHA-512 | `grep ENCRYPT_METHOD /etc/login.defs` | `YESCRYPT` or `SHA512` | Makes offline cracking expensive | 5.4.1.4 strong password hashing |
| A15 | No account has an empty password hash | `sudo awk -F: '$2==""' /etc/shadow` | no output | Same as A03 for local logins | 5.4 User accounts |
| A16 | root password is locked | `sudo passwd -S root` | status `L` | root is reached through sudo, with an audit trail | 5.4.2.4 root account access is controlled |
| A17 | Account lockout after failures | `grep pam_faillock /etc/pam.d/common-auth` | module present | Local brute force is throttled | 5.3.2.2 pam_faillock enabled |

## 2. Network and firewall

| ID | What to check | Command (read-only) | Expected | Why it matters | CIS |
|---|---|---|---|---|---|---|
| N01 | Host firewall is active | `sudo ufw status` | `Status: active` | Nothing is reachable by accident | 4.2.3 ufw service enabled |
| N02 | Default policy denies incoming | `sudo ufw status verbose` | `Default: deny (incoming)` | Allow-list model | 4.2.7 ufw default deny firewall policy |
| N03 | Docker traffic has its own filter | `sudo iptables -S DOCKER-USER` | explicit rules, not only `RETURN` | Published container ports bypass ufw INPUT rules | (Docker Benchmark 2.4 iptables changes) |
| N04 | No second persistence layer next to ufw | `dpkg -s iptables-persistent` | not installed | Two rule managers fight each other | 4.2.2 iptables-persistent not installed with ufw |
| N05 | IP forwarding is off | `sysctl net.ipv4.ip_forward` | `0` | A non-router host should not forward packets | 3.3.1 ip forwarding disabled |
| N06 | Review listeners | `ss -tln` | each non-loopback listener has an owner and a firewall rule | Unknown listeners are unknown risk | 2.1.22 only approved services listening |

## 3. Services

| ID | What to check | Command (read-only) | Expected | Why it matters | CIS |
|---|---|---|---|---|---|---|
| S-svc-avahi-daemon | mDNS/Avahi is not running | `systemctl is-active avahi-daemon` | `inactive` | Broadcasts host information on the LAN | 2.1.2 avahi daemon not in use |
| S-pkg-telnet, S-pkg-ftp | Legacy clients are not installed | `dpkg -s telnet ftp` | not installed | Plain-text clients invite plain-text habits | 2.2.4 telnet client, 2.2.6 ftp client |
| S-pkg-* (others) | No NIS, rsh, talk, LDAP client | `dpkg -s nis rsh-client talk ldap-utils` | not installed | Legacy, weak or unneeded | 2.2.1 NIS, 2.2.2 rsh, 2.2.3 talk, 2.2.5 ldap clients |
| S-svc-* | No server daemons the host does not need (cups, rpcbind, smbd, nfs, vsftpd, bind9, dhcp, snmpd, apache2, nginx) | `systemctl is-active <unit>` | `inactive` | Every daemon is attack surface | 2.1.3 to 2.1.19 server services not in use |
| S20 | Exactly one time-sync daemon | `systemctl is-active systemd-timesyncd chrony` | one active | Consistent timestamps across logs | 2.3.1.1 single time synchronization daemon |
| S21 | No exposed mail transfer agent | `ss -tln \| grep -E ':(25\|465\|587)\b'` | none or loopback | Open relay and spam risk | 2.1.21 MTA local-only |

## 4. Kernel and sysctl

| ID | What to check | Command (read-only) | Expected | Why it matters | CIS |
|---|---|---|---|---|---|---|
| K01 | ASLR | `sysctl kernel.randomize_va_space` | `2` | Makes memory-corruption exploits harder | 1.5.1 ASLR enabled |
| K02 | ptrace restricted | `sysctl kernel.yama.ptrace_scope` | `>= 1` | A compromised process cannot read other processes | 1.5.2 ptrace_scope restricted |
| K03 | No core dumps from SUID programs | `sysctl fs.suid_dumpable` | `0` | Dumps can contain secrets | 1.5.3 core dumps restricted |
| K04 | SYN cookies | `sysctl net.ipv4.tcp_syncookies` | `1` | Survives SYN floods | 3.3.10 tcp syn cookies enabled |
| K05 | Reverse-path filtering | `sysctl net.ipv4.conf.all.rp_filter` | `1` | Drops spoofed source addresses | 3.3.7 reverse path filtering |
| K06 | Source routing refused | `sysctl net.ipv4.conf.all.accept_source_route` | `0` | Prevents attacker-chosen paths | 3.3.8 source routed packets |
| K07 | ICMP redirects refused | `sysctl net.ipv4.conf.all.accept_redirects` | `0` | Prevents route poisoning | 3.3.5 icmp redirects not accepted |
| K08 | ICMP redirects not sent | `sysctl net.ipv4.conf.all.send_redirects` | `0` | A host is not a router | 3.3.2 packet redirect sending disabled |
| K09 | Martian packets are logged | `sysctl net.ipv4.conf.all.log_martians` | `1` | Spoofing leaves a trace | 3.3.9 suspicious packets logged |
| K10 | Broadcast ICMP ignored | `sysctl net.ipv4.icmp_echo_ignore_broadcasts` | `1` | No amplification (smurf) | 3.3.4 broadcast icmp requests ignored |
| K11 | Bogus ICMP errors ignored | `sysctl net.ipv4.icmp_ignore_bogus_error_responses` | `1` | Log noise and abuse | 3.3.3 bogus icmp responses ignored |
| K12 | `dmesg` and kernel pointers restricted | `sysctl kernel.dmesg_restrict kernel.kptr_restrict` | `1`, `>= 1` | Hides addresses used to build exploits | (extra, not a numbered CIS item) |
| K14 | AppArmor loaded | `cat /sys/module/apparmor/parameters/enabled` | `Y` | Mandatory access control for confined services | 1.3.1.1 to 1.3.1.2 AppArmor installed and enabled |
| K15 | All AppArmor profiles enforcing | `sudo aa-status --complaining` | `0` | Complain mode only logs | 1.3.1.4 all AppArmor profiles enforcing |

## 5. Logging and auditing

| ID | What to check | Command (read-only) | Expected | Why it matters | CIS |
|---|---|---|---|---|---|---|
| L01 | journald running | `systemctl is-active systemd-journald` | `active` | Base log source | 6.1.1.1 journald enabled and active |
| L02 | Journal is persistent | `ls -d /var/log/journal` | exists | Logs survive a reboot, including the one after an incident | 6.1.2.4 journald Storage |
| L03 | rsyslog running | `systemctl is-active rsyslog` | `active` | Classic text logs (`auth.log`) | 6.1.3.2 rsyslog enabled and active |
| L04 | auditd installed | `dpkg -s auditd` | installed | Kernel-level audit trail (exec, file and privilege changes) | 6.2.1.1 auditd packages installed |
| L05 | auditd running | `systemctl is-active auditd` | `active` | Same | 6.2.1.2 auditd enabled and active |
| L06 | File-integrity monitoring | `dpkg -s aide` | installed, scheduled | Detects changed binaries and configs | 6.3.1 AIDE installed, 6.3.2 integrity regularly checked |
| L07 | Logs leave the host | `grep -rE '@@?' /etc/rsyslog.conf /etc/rsyslog.d` | a remote destination | An attacker with root can delete local logs | 6.1.3.6 rsyslog sends to a remote log host |
| L08 | Authentication log exists | `ls /var/log/auth.log` | exists | Source for brute-force detection | 6.1.3.5 rsyslog logging configured |
| L09 | Log rotation scheduled | `systemctl is-enabled logrotate.timer` | `enabled` | Prevents a full disk | 6.1.3.8 logrotate configured |
| L10 | Automatic ban of brute-force sources | `systemctl is-active fail2ban` | `active` | Reduces noise from SSH scanners | (not in CIS; common control) |

## 6. Updates

| ID | What to check | Command (read-only) | Expected | Why it matters | CIS |
|---|---|---|---|---|---|---|
| U01 | Unattended security updates | `systemctl is-active unattended-upgrades; grep Unattended /etc/apt/apt.conf.d/20auto-upgrades` | active, `"1"` | Patches without waiting for a person | 1.2.2.1 updates and patches installed |
| U02 | No pending security updates | `apt-get -s dist-upgrade \| grep '^Inst' \| grep -ci security` | `0` | Known CVEs left open | 1.2.2.1 updates and patches installed |
| U03 | No reboot pending | `test -f /var/run/reboot-required` | file absent | A kernel fix is not active until reboot | 1.2.2.1 |
| U04 | Running the newest installed kernel | `uname -r` vs `ls /boot/vmlinuz-*` | equal | Same | 1.2.2.1 |
| U05 | Repositories and GPG keys are the expected ones | `apt-cache policy`, `ls /etc/apt/sources.list.d` | only intended sources | Supply-chain integrity | 1.2.1.1 GPG keys configured, 1.2.1.2 repositories configured |

## 7. Docker containers

Aggregated over all running containers (`check.sh` prints `bad/total`).

| ID | What to check | Command (read-only) | Expected | Why it matters | Docker Benchmark |
|---|---|---|---|---|---|---|
| D01 | No privileged containers | `docker inspect -f '{{.HostConfig.Privileged}}' $(docker ps -q)` | all `false` | Privileged means near-root on the host | 5.5 privileged containers not used |
| D02 | Docker socket not mounted read-write | `docker inspect -f '{{range .Mounts}}{{.Source}} {{.RW}}{{end}}' ...` | none | The socket is root on the host | 5.32 Docker socket not mounted inside containers |
| D03 | `no-new-privileges` | `docker inspect -f '{{.HostConfig.SecurityOpt}}' ...` | `[no-new-privileges:true]` | Blocks setuid escalation | 5.26 restricted from acquiring additional privileges |
| D04 | Capabilities dropped | `docker inspect -f '{{.HostConfig.CapDrop}}' ...` | `[ALL]` + minimal `CapAdd` | Least privilege | 5.4 kernel capabilities restricted |
| D05 | Read-only root filesystem | `docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' ...` | `true` | Limits persistence of a compromise | 5.13 root filesystem mounted read only |
| D06 | Host network not shared | `docker inspect -f '{{.HostConfig.NetworkMode}}' ...` | not `host` | Bypasses network isolation | 5.10 host network namespace not shared |
| D07 | Memory limits | `docker inspect -f '{{.HostConfig.Memory}}' ...` | `> 0` | One container cannot starve the host | 5.11 memory usage limited |
| D08 | Published ports bound to a specific address | `docker inspect -f '{{.HostConfig.PortBindings}}' ...` | not `0.0.0.0` | Narrows exposure; ufw/DOCKER-USER are the second layer | 5.14 incoming traffic bound to a specific interface |
| D09 | Healthchecks | `docker inspect -f '{{.State.Health}}' ...` | present | Orchestration and alerting know what is broken | 4.6 HEALTHCHECK added to images |
| D10 | Non-root user | `docker inspect -f '{{.Config.User}}' ...` | set | A container breakout starts as an unprivileged user | 4.1 a user for the container created |
| D11 | Host PID/IPC namespaces not shared | `docker inspect -f '{{.HostConfig.PidMode}} {{.HostConfig.IpcMode}}' ...` | not `host` | Process and memory isolation | 5.16 host process namespace, 5.17 host IPC namespace |
| D12 | Few users in the `docker` group | `getent group docker` | minimal | Membership is root-equivalent | 1.1.2 only trusted users control the daemon |
| D13 | Socket permissions | `stat -c '%a %U:%G' /var/run/docker.sock` | `660 root:docker` | Limits who can talk to the daemon | 3.x socket and service file permissions |
| D14 | `live-restore` | `grep live-restore /etc/docker/daemon.json` | `true` | Containers survive a daemon restart | 2.15 live restore enabled |
| D15 | Daemon-wide `no-new-privileges` | `grep no-new-privileges /etc/docker/daemon.json` | `true` | Safe default for new containers | 2.14 containers restricted from acquiring new privileges |
| D16 | Log rotation for container logs | `grep log- /etc/docker/daemon.json` | driver and `max-size` | Prevents full disks | 2.13 centralized and remote logging |

## Out of scope for the script

These need a reboot, a change, or a decision that is outside a read-only audit:

- Separate partitions and mount options for `/tmp`, `/var`, `/home` (1.1.2.x), bootloader password (1.4), warning banners (1.6).
- World-writable files, unowned files and the SUID/SGID inventory (7.1.11 to 7.1.13): full-filesystem scans are slow on a busy host.
- Password-quality settings inside PAM (5.3.2.3) once `libpam-pwquality` is installed (A13).
- Docker: rootless mode (2.1), user-namespace remapping, custom seccomp profile (2.17), content trust (4.5), per-image CVE scanning.
- Router, DNS and tunnel configuration: see the companion repositories `homelab-dns-network` and `homelab-docker-hardening`.
