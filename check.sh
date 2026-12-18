#!/bin/bash
# Read-only hardening checks for Ubuntu Server 24.04 + Docker.
# Mirrors the checklist in README.md. Changes nothing: no installs, no restarts, no writes.
#
# Usage:  ./check.sh [--no-sudo] [--json]
#   --no-sudo  skip checks that need root (they are reported as SKIP)
#   --json     print one JSON object per line instead of the table
#
# Checks marked [sudo] use `sudo -n` (non-interactive, read-only commands only).
# Docker checks need membership of the docker group or sudo.

NO_SUDO=0
JSON=0
for a in "$@"; do
  case "$a" in
    --no-sudo) NO_SUDO=1 ;;
    --json) JSON=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
  esac
done

SUDO=""
if [[ $EUID -ne 0 ]]; then
  if (( NO_SUDO == 0 )) && command -v sudo >/dev/null && sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
  else
    SUDO="__none__"
  fi
fi

PASS=0 FAIL=0 SKIP=0 INFO=0

res() { # id result message
  local id="$1" r="$2" msg="$3"
  case "$r" in PASS) ((PASS++));; FAIL) ((FAIL++));; SKIP) ((SKIP++));; INFO) ((INFO++));; esac
  if (( JSON )); then
    printf '{"id":"%s","result":"%s","note":"%s"}\n' "$id" "$r" "${msg//\"/\'}"
  else
    printf '%-5s %-5s %s\n' "$id" "$r" "$msg"
  fi
}

need_sudo() { [[ $SUDO != "__none__" ]]; }
run_root() { if [[ $EUID -eq 0 ]]; then "$@"; else $SUDO "$@"; fi; }
installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }
active() { systemctl is-active --quiet "$1" 2>/dev/null; }
sysctl_is() { # id key expected description
  local v; v=$(sysctl -n "$2" 2>/dev/null)
  if [[ -z $v ]]; then res "$1" SKIP "$2 not readable"
  elif [[ $v == "$3" ]]; then res "$1" PASS "$4 ($2=$v)"
  else res "$1" FAIL "$4 ($2=$v, expected $3)"; fi
}

# ---------- A: accounts, sudo, SSH ----------
if need_sudo; then
  SSHD=$(run_root sshd -T 2>/dev/null)
  sshd_is() { # id key expected description
    local v; v=$(awk -v k="$2" 'tolower($1)==k {print tolower($2); exit}' <<<"$SSHD")
    if [[ -z $v ]]; then res "$1" SKIP "sshd -T gave no value for $2 [sudo]"
    elif [[ $v == "$3" ]]; then res "$1" PASS "$4 [sudo]"
    else res "$1" FAIL "$4: $2=$v, expected $3 [sudo]"; fi
  }
  sshd_is A01 permitrootlogin no "Root login over SSH disabled"
  sshd_is A02 passwordauthentication no "SSH password authentication disabled"
  sshd_is A03 permitemptypasswords no "Empty passwords refused"
  sshd_is A04 x11forwarding no "X11 forwarding disabled"
  sshd_is A05 hostbasedauthentication no "Host-based authentication disabled"
  v=$(awk '$1=="maxauthtries" {print $2}' <<<"$SSHD")
  if [[ -n $v && $v -le 4 ]]; then res A06 PASS "MaxAuthTries <= 4 [sudo]"; else res A06 FAIL "MaxAuthTries=$v, expected <= 4 [sudo]"; fi
  v=$(awk '$1=="clientaliveinterval" {print $2}' <<<"$SSHD")
  if [[ -n $v && $v -gt 0 ]]; then res A07 PASS "ClientAliveInterval set [sudo]"; else res A07 FAIL "ClientAliveInterval=$v (idle sessions never dropped) [sudo]"; fi
  v=$(awk '$1=="loglevel" {print $2}' <<<"$SSHD")
  v=${v,,}; if [[ $v == info || $v == verbose ]]; then res A08 PASS "LogLevel $v [sudo]"; else res A08 FAIL "LogLevel=$v [sudo]"; fi
else
  for i in A01 A02 A03 A04 A05 A06 A07 A08; do res "$i" SKIP "needs sudo (sshd -T)"; done
fi
read -r mode owner < <(stat -c '%a %U' /etc/ssh/sshd_config 2>/dev/null)
if [[ $owner == root && ${mode:-777} -le 600 ]]; then res A09 PASS "sshd_config owned by root, mode $mode"; else res A09 FAIL "sshd_config owner=$owner mode=$mode (CIS wants 600; Ubuntu ships 644)"; fi
n=$(awk -F: '$3==0 && $1!="root"' /etc/passwd | wc -l)
if (( n == 0 )); then res A10 PASS "root is the only UID 0 account"; else res A10 FAIL "$n extra UID 0 account(s)"; fi
if grep -rqsE '^\s*Defaults\s+.*use_pty' /etc/sudoers /etc/sudoers.d 2>/dev/null; then res A11 PASS "sudo uses a pty"
elif need_sudo && run_root grep -rqsE '^\s*Defaults\s+.*use_pty' /etc/sudoers /etc/sudoers.d; then res A11 PASS "sudo uses a pty [sudo]"
else res A11 FAIL "sudo 'use_pty' not set (or not readable without sudo)"; fi
if need_sudo && run_root grep -rqsE '^\s*Defaults\s+.*logfile' /etc/sudoers /etc/sudoers.d; then res A12 PASS "sudo logfile configured [sudo]"
elif need_sudo; then res A12 FAIL "sudo logfile not configured (sudo still logs to journald/auth.log) [sudo]"
else res A12 SKIP "needs sudo"; fi
if installed libpam-pwquality; then res A13 PASS "libpam-pwquality installed"; else res A13 FAIL "libpam-pwquality not installed"; fi
if grep -qE '^\s*ENCRYPT_METHOD\s+(YESCRYPT|SHA512)' /etc/login.defs; then res A14 PASS "Strong password hashing (login.defs)"; else res A14 FAIL "ENCRYPT_METHOD not YESCRYPT/SHA512"; fi
if need_sudo; then
  n=$(run_root awk -F: '$2==""' /etc/shadow | wc -l)
  if (( n == 0 )); then res A15 PASS "No account with an empty password hash [sudo]"; else res A15 FAIL "$n account(s) with empty password hash [sudo]"; fi
  st=$(run_root passwd -S root 2>/dev/null | awk '{print $2}')
  if [[ $st == L || $st == LK ]]; then res A16 PASS "root password locked [sudo]"; else res A16 FAIL "root password status=$st [sudo]"; fi
else
  res A15 SKIP "needs sudo"; res A16 SKIP "needs sudo"
fi
if grep -qE 'pam_faillock' /etc/pam.d/common-auth 2>/dev/null; then res A17 PASS "pam_faillock enabled"; else res A17 FAIL "pam_faillock not enabled in common-auth"; fi

# ---------- N: network and firewall ----------
if need_sudo; then
  UFW=$(run_root ufw status verbose 2>/dev/null)
  if grep -q '^Status: active' <<<"$UFW"; then res N01 PASS "ufw active [sudo]"; else res N01 FAIL "ufw not active [sudo]"; fi
  if grep -qE 'Default: deny \(incoming\)' <<<"$UFW"; then res N02 PASS "ufw default deny incoming [sudo]"; else res N02 FAIL "ufw default incoming is not deny [sudo]"; fi
  n=$(run_root iptables -S DOCKER-USER 2>/dev/null | grep -c -- '-j DROP')
  if (( n > 0 )); then res N03 PASS "DOCKER-USER chain has $n DROP rule(s) [sudo]"; else res N03 FAIL "DOCKER-USER chain has no DROP rules [sudo]"; fi
else
  res N01 SKIP "needs sudo"; res N02 SKIP "needs sudo"; res N03 SKIP "needs sudo"
fi
if installed iptables-persistent; then res N04 FAIL "iptables-persistent installed next to ufw"; else res N04 PASS "iptables-persistent not installed"; fi
sysctl_is N05 net.ipv4.ip_forward 0 "IP forwarding off (a Docker host needs it on: expected exception)"
n=$(ss -H -tln 2>/dev/null | awk '{print $4}' | grep -Ecv '^(127\.|\[::1\]|::1)')
res N06 INFO "$n TCP listener(s) not bound to loopback only (compare with ufw rules and docker ps)"

# ---------- S: services ----------
for p in avahi-daemon cups telnet rsh-client talk nis ldap-utils ftp; do
  if installed "$p"; then res "S-pkg-$p" FAIL "package $p installed"; else res "S-$p" PASS "package $p not installed"; fi
done
for u in avahi-daemon rpcbind cups smbd nfs-server vsftpd bind9 isc-dhcp-server snmpd apache2 nginx; do
  if active "$u"; then res "S-svc-$u" FAIL "service $u active"; else res "S-$u" PASS "service $u not active"; fi
done
t=0; for u in systemd-timesyncd chrony; do active "$u" && ((t++)); done
if (( t == 1 )); then res S20 PASS "exactly one time-sync daemon active"; else res S20 FAIL "$t time-sync daemons active"; fi
if ss -H -tln 2>/dev/null | awk '{print $4}' | grep -qE ':(25|465|587)$' && ! ss -H -tln | awk '{print $4}' | grep -E ':(25|465|587)$' | grep -qvE '^(127\.|\[::1\])'; then res S21 PASS "MTA (if any) listens on loopback only"
elif ss -H -tln 2>/dev/null | awk '{print $4}' | grep -qE ':(25|465|587)$'; then res S21 FAIL "an MTA port is exposed"
else res S21 PASS "no MTA listening"; fi

# ---------- K: kernel and sysctl ----------
sysctl_is K01 kernel.randomize_va_space 2 "ASLR enabled"
v=$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null)
if [[ -n $v && $v -ge 1 ]]; then res K02 PASS "ptrace restricted (ptrace_scope=$v)"; else res K02 FAIL "ptrace_scope=$v"; fi
sysctl_is K03 fs.suid_dumpable 0 "SUID core dumps disabled"
sysctl_is K04 net.ipv4.tcp_syncookies 1 "TCP SYN cookies on"
sysctl_is K05 net.ipv4.conf.all.rp_filter 1 "Reverse-path filtering strict"
sysctl_is K06 net.ipv4.conf.all.accept_source_route 0 "Source-routed packets refused"
sysctl_is K07 net.ipv4.conf.all.accept_redirects 0 "ICMP redirects refused"
sysctl_is K08 net.ipv4.conf.all.send_redirects 0 "ICMP redirects not sent"
sysctl_is K09 net.ipv4.conf.all.log_martians 1 "Martian packets logged"
sysctl_is K10 net.ipv4.icmp_echo_ignore_broadcasts 1 "Broadcast ICMP ignored"
sysctl_is K11 net.ipv4.icmp_ignore_bogus_error_responses 1 "Bogus ICMP errors ignored"
sysctl_is K12 kernel.dmesg_restrict 1 "dmesg restricted to root"
sysctl_is K13 kernel.kptr_restrict 1 "Kernel pointers hidden (>=1)"
if [[ $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) == Y ]] && active apparmor; then res K14 PASS "AppArmor enabled and loaded"; else res K14 FAIL "AppArmor not enabled"; fi
if need_sudo; then
  enf=$(run_root aa-status --enforced 2>/dev/null)
  comp=$(run_root aa-status --complaining 2>/dev/null)
  if [[ ! $enf =~ ^[0-9]+$ || ! $comp =~ ^[0-9]+$ ]]; then res K15 SKIP "aa-status unavailable"
  elif (( comp == 0 )); then res K15 PASS "all $enf loaded profiles enforcing [sudo]"
  else res K15 FAIL "$comp profile(s) in complain mode [sudo]"; fi
else res K15 SKIP "needs sudo"; fi

# ---------- L: logging and auditing ----------
if active systemd-journald; then res L01 PASS "journald active"; else res L01 FAIL "journald not active"; fi
if [[ -d /var/log/journal ]]; then res L02 PASS "journald storage is persistent"; else res L02 FAIL "journald storage is volatile"; fi
if active rsyslog; then res L03 PASS "rsyslog active"; else res L03 FAIL "rsyslog not active"; fi
if installed auditd; then res L04 PASS "auditd installed"; else res L04 FAIL "auditd not installed"; fi
if active auditd; then res L05 PASS "auditd active"; else res L05 FAIL "auditd not active"; fi
if installed aide; then res L06 PASS "AIDE installed"; else res L06 FAIL "AIDE not installed (no file-integrity monitoring)"; fi
if grep -rqsE '^\s*[^#].*@@?[A-Za-z0-9._\[-]+' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null; then res L07 PASS "rsyslog forwards to a remote host"; else res L07 FAIL "no remote log destination configured"; fi
if [[ -f /var/log/auth.log ]]; then res L08 PASS "auth log present (/var/log/auth.log)"; else res L08 FAIL "no auth log file"; fi
if [[ -f /etc/logrotate.conf ]] && systemctl is-enabled --quiet logrotate.timer 2>/dev/null; then res L09 PASS "logrotate timer enabled"; else res L09 FAIL "logrotate timer not enabled"; fi
if installed fail2ban && active fail2ban; then res L10 PASS "fail2ban active"; else res L10 FAIL "fail2ban not installed/active (no automatic ban of brute-force sources)"; fi

# ---------- U: updates ----------
if grep -rhsE 'APT::Periodic::Unattended-Upgrade\s+"1"' /etc/apt/apt.conf.d >/dev/null && active unattended-upgrades; then res U01 PASS "unattended-upgrades enabled and active"; else res U01 FAIL "unattended-upgrades not enabled"; fi
n=$(apt-get -s dist-upgrade 2>/dev/null | grep -c '^Inst')
s=$(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst' | grep -ci security)
if (( s == 0 )); then res U02 PASS "no pending security updates (simulated; $n pending in total)"; else res U02 FAIL "$s pending security update(s)"; fi
if [[ -f /var/run/reboot-required ]]; then res U03 FAIL "reboot required"; else res U03 PASS "no reboot pending"; fi
latest=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's|.*/vmlinuz-||' | sort -V | tail -1)
if [[ -n $latest && $(uname -r) == "$latest" ]]; then res U04 PASS "running the newest installed kernel"; else res U04 FAIL "running $(uname -r), newest installed is ${latest:-unknown}"; fi
if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]]; then res U05 PASS "apt periodic config present"; else res U05 FAIL "apt periodic config missing"; fi

# ---------- D: Docker ----------
if ! command -v docker >/dev/null; then
  res D00 SKIP "docker not installed"
else
  DK="docker"
  docker ps -q >/dev/null 2>&1 || { need_sudo && DK="$SUDO docker"; [[ $EUID -eq 0 ]] && DK="docker"; }
  ids=$($DK ps -q 2>/dev/null)
  if [[ -z $ids ]]; then
    res D00 SKIP "cannot list containers (no docker access)"
  else
    total=$(wc -l <<<"$ids")
    fmt() { $DK inspect --format "$1" $ids 2>/dev/null; }
    cnt() { grep -c "$1" <<<"$2"; }
    ratio() { # id label bad_count message_when_bad message_when_ok
      if (( $2 == 0 )); then res "$1" PASS "$4 (0/$total)"; else res "$1" FAIL "$3 ($2/$total)"; fi
    }
    ratio D01 "$(cnt true "$(fmt '{{.HostConfig.Privileged}}')")" "privileged containers" "No privileged containers"
    ratio D02 "$(fmt '{{range .Mounts}}{{if eq .Source "/var/run/docker.sock"}}{{if .RW}}rw{{end}}{{end}}{{end}}' | grep -c rw)" "containers with the Docker socket mounted read-write" "No container mounts the Docker socket read-write"
    ratio D03 "$(fmt '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}' | grep -vc 'no-new-privileges:true')" "containers without no-new-privileges" "All containers set no-new-privileges"
    ratio D04 "$(fmt '{{if .HostConfig.CapDrop}}{{range .HostConfig.CapDrop}}{{if eq . "ALL"}}y{{end}}{{end}}{{end}}' | grep -vc y)" "containers without cap_drop: ALL" "All containers drop all capabilities"
    ratio D05 "$(cnt false "$(fmt '{{.HostConfig.ReadonlyRootfs}}')")" "containers with a writable root filesystem" "All containers have a read-only root filesystem"
    ratio D06 "$(cnt host "$(fmt '{{.HostConfig.NetworkMode}}')")" "containers on the host network" "No container uses the host network"
    ratio D07 "$(cnt '^0$' "$(fmt '{{.HostConfig.Memory}}')")" "containers without a memory limit" "All containers have a memory limit"
    ratio D08 "$(fmt '{{range $p,$b := .HostConfig.PortBindings}}{{range $b}}{{if or (eq .HostIp "") (eq .HostIp "0.0.0.0")}}x{{end}}{{end}}{{end}}' | grep -c x)" "containers publishing a port on all interfaces" "All published ports bound to a specific address"
    ratio D09 "$(fmt '{{if .State.Health}}ok{{else}}none{{end}}' | grep -c none)" "containers without a healthcheck" "All containers have a healthcheck"
    ratio D10 "$(fmt '{{.Config.User}}' | grep -c '^$')" "containers running as the image default user (often root)" "All containers set an explicit user"
    ratio D11 "$(fmt '{{.HostConfig.PidMode}} {{.HostConfig.IpcMode}}' | grep -c host)" "containers sharing the host PID/IPC namespace" "No container shares host PID/IPC namespaces"
  fi
  g=$(getent group docker | awk -F: '{n=split($4,a,","); print ($4==""?0:n)}')
  res D12 INFO "${g:-0} user(s) in the docker group (each is root-equivalent)"
  read -r mode owner < <(stat -c '%a %U:%G' /var/run/docker.sock 2>/dev/null)
  if [[ $mode == 660 && $owner == root:docker ]]; then res D13 PASS "docker.sock is root:docker 660"; else res D13 FAIL "docker.sock is $owner $mode"; fi
  if [[ -f /etc/docker/daemon.json ]]; then
    d=$(run_root cat /etc/docker/daemon.json 2>/dev/null)
    if grep -Eq '"live-restore"[[:space:]]*:[[:space:]]*true' <<<"$d"; then res D14 PASS "live-restore enabled"; else res D14 FAIL "live-restore not enabled"; fi
    if grep -Eq '"no-new-privileges"[[:space:]]*:[[:space:]]*true' <<<"$d"; then res D15 PASS "daemon-wide no-new-privileges"; else res D15 FAIL "daemon-wide no-new-privileges not set"; fi
    if grep -Eq '"log-(driver|opts)"' <<<"$d"; then res D16 PASS "log driver/rotation configured"; else res D16 FAIL "no log rotation configured in daemon.json"; fi
  else
    res D14 FAIL "no /etc/docker/daemon.json (live-restore off)"; res D15 FAIL "daemon-wide no-new-privileges not set"; res D16 FAIL "no log rotation configured in daemon.json"
  fi
fi

if (( JSON == 0 )); then
  echo "----"
  echo "PASS=$PASS FAIL=$FAIL SKIP=$SKIP INFO=$INFO"
fi
exit 0
