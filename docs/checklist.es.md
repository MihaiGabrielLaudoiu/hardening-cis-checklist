# Lista de comprobación: Ubuntu Server 24.04 + Docker

[English](checklist.md) | Español

Cada fila tiene la misma forma: **qué comprobar**, un **comando de solo lectura**, el **resultado esperado**, **por qué importa**, la
**referencia CIS** (solo número de sección y título corto; el texto del benchmark no se reproduce). Anota el resultado de tu propio host junto a cada fila.

- CIS Ubuntu Linux 24.04 LTS Benchmark: los números de sección siguen la v1.0.0. Docker Benchmark: los números de sección siguen los ID de prueba actuales de docker-bench-security (línea v1.6). La numeración puede cambiar entre versiones del benchmark; compruébala contra la versión que tengas.
- Los comandos marcados con `sudo` solo leen estado (`sshd -T`, `ufw status`, `aa-status`, `cat`). No se cambia nada.
- La columna `ID` coincide con el ID que imprime [`check.sh`](../check.sh).

## 1. Cuentas y SSH

| ID | Qué comprobar | Comando (solo lectura) | Esperado | Por qué importa | CIS |
|---|---|---|---|---|---|---|
| A01 | Root no puede iniciar sesión por SSH | `sudo sshd -T \| grep -i permitrootlogin` | `no` | Una cuenta compartida y muy conocida es el primer objetivo de fuerza bruta | 5.1.20 sshd PermitRootLogin |
| A02 | La autenticación SSH por contraseña está desactivada | `sudo sshd -T \| grep -i passwordauthentication` | `no` | Elimina la adivinación de contraseñas contra SSH | (5.1 SSH server, política del sitio) |
| A03 | Las contraseñas vacías se rechazan | `sudo sshd -T \| grep -i permitemptypasswords` | `no` | Una contraseña vacía hace trivial cualquier inicio de sesión | 5.1.19 sshd PermitEmptyPasswords |
| A04 | El reenvío X11 está desactivado | `sudo sshd -T \| grep -i x11forwarding` | `no` | Servidor sin interfaz: solo amplía la superficie de ataque | 5.1.8 sshd DisableForwarding |
| A05 | La autenticación basada en host está desactivada | `sudo sshd -T \| grep -i hostbasedauthentication` | `no` | Confía en el host cliente en lugar del usuario | 5.1.10 sshd HostbasedAuthentication |
| A06 | Pocos intentos de autenticación por conexión | `sudo sshd -T \| grep -i maxauthtries` | `<= 4` | Ralentiza la adivinación en línea | 5.1.16 sshd MaxAuthTries |
| A07 | Las sesiones inactivas se cierran | `sudo sshd -T \| grep -i clientalive` | intervalo `> 0` | Las sesiones olvidadas no permanecen abiertas durante días | 5.1.7 sshd ClientAliveInterval and ClientAliveCountMax |
| A08 | SSH registra en nivel INFO o VERBOSE | `sudo sshd -T \| grep -i loglevel` | `info` o `verbose` | Necesario para reconstruir quién inició sesión y con qué clave | 5.1.14 sshd LogLevel |
| A09 | `sshd_config` es propiedad de root y no tiene escritura para grupo ni para otros | `stat -c '%a %U' /etc/ssh/sshd_config` | `600`, `root` | Evita la manipulación de la configuración del demonio | 5.1.1 Permissions on sshd_config |
| A10 | root es el único UID 0 | `awk -F: '$3==0' /etc/passwd` | una línea, `root` | Un segundo UID 0 es un root oculto | 5.4.2.1 root is the only UID 0 account |
| A11 | `sudo` asigna un pty | `sudo grep -r use_pty /etc/sudoers /etc/sudoers.d` | `Defaults use_pty` | Impide que un proceso en segundo plano secuestre la sesión privilegiada | 5.2.2 sudo commands use pty |
| A12 | `sudo` tiene su propio archivo de registro | `sudo grep -r logfile /etc/sudoers /etc/sudoers.d` | `Defaults logfile=...` | Un rastro separado que sobrevive a un borrado del journal | 5.2.3 sudo log file exists |
| A13 | La biblioteca de calidad de contraseñas está instalada | `dpkg -s libpam-pwquality` | instalada | Impone longitud y complejidad a las contraseñas locales | 5.3.1.3 libpam-pwquality installed |
| A14 | Las contraseñas se hashean con yescrypt o SHA-512 | `grep ENCRYPT_METHOD /etc/login.defs` | `YESCRYPT` o `SHA512` | Hace costoso el craqueo offline | 5.4.1.4 strong password hashing |
| A15 | Ninguna cuenta tiene un hash de contraseña vacío | `sudo awk -F: '$2==""' /etc/shadow` | sin salida | Igual que A03 para inicios de sesión locales | 5.4 User accounts |
| A16 | La contraseña de root está bloqueada | `sudo passwd -S root` | estado `L` | root se alcanza mediante sudo, con rastro de auditoría | 5.4.2.4 root account access is controlled |
| A17 | Bloqueo de cuenta tras fallos | `grep pam_faillock /etc/pam.d/common-auth` | módulo presente | Se limita la fuerza bruta local | 5.3.2.2 pam_faillock enabled |

## 2. Red y cortafuegos

| ID | Qué comprobar | Comando (solo lectura) | Esperado | Por qué importa | CIS |
|---|---|---|---|---|---|---|
| N01 | El cortafuegos del host está activo | `sudo ufw status` | `Status: active` | Nada es accesible por accidente | 4.2.3 ufw service enabled |
| N02 | La política por defecto deniega las entradas | `sudo ufw status verbose` | `Default: deny (incoming)` | Modelo de lista de permitidos | 4.2.7 ufw default deny firewall policy |
| N03 | El tráfico de Docker tiene su propio filtro | `sudo iptables -S DOCKER-USER` | reglas explícitas, no solo `RETURN` | Los puertos publicados de los contenedores eluden las reglas de INPUT de ufw | (Docker Benchmark 2.4 iptables changes) |
| N04 | No hay una segunda capa de persistencia junto a ufw | `dpkg -s iptables-persistent` | no instalado | Dos gestores de reglas se pisan entre sí | 4.2.2 iptables-persistent not installed with ufw |
| N05 | El reenvío de IP está desactivado | `sysctl net.ipv4.ip_forward` | `0` | Un host que no es router no debería reenviar paquetes | 3.3.1 ip forwarding disabled |
| N06 | Revisar los listeners | `ss -tln` | cada listener no loopback tiene un responsable y una regla de cortafuegos | Los listeners desconocidos son un riesgo desconocido | 2.1.22 only approved services listening |

## 3. Servicios

| ID | Qué comprobar | Comando (solo lectura) | Esperado | Por qué importa | CIS |
|---|---|---|---|---|---|---|
| S-svc-avahi-daemon | mDNS/Avahi no está en ejecución | `systemctl is-active avahi-daemon` | `inactive` | Difunde información del host en la LAN | 2.1.2 avahi daemon not in use |
| S-pkg-telnet, S-pkg-ftp | Los clientes heredados no están instalados | `dpkg -s telnet ftp` | no instalados | Los clientes de texto plano invitan a hábitos de texto plano | 2.2.4 telnet client, 2.2.6 ftp client |
| S-pkg-* (others) | No hay clientes NIS, rsh, talk ni LDAP | `dpkg -s nis rsh-client talk ldap-utils` | no instalados | Heredados, débiles o innecesarios | 2.2.1 NIS, 2.2.2 rsh, 2.2.3 talk, 2.2.5 ldap clients |
| S-svc-* | No hay demonios de servidor que el host no necesite (cups, rpcbind, smbd, nfs, vsftpd, bind9, dhcp, snmpd, apache2, nginx) | `systemctl is-active <unit>` | `inactive` | Cada demonio es superficie de ataque | 2.1.3 to 2.1.19 server services not in use |
| S20 | Exactamente un demonio de sincronización horaria | `systemctl is-active systemd-timesyncd chrony` | uno activo | Marcas de tiempo coherentes en los registros | 2.3.1.1 single time synchronization daemon |
| S21 | Ningún MTA expuesto | `ss -tln \| grep -E ':(25\|465\|587)\b'` | ninguno o solo loopback | Riesgo de relé abierto y de spam | 2.1.21 MTA local-only |

## 4. Kernel y sysctl

| ID | Qué comprobar | Comando (solo lectura) | Esperado | Por qué importa | CIS |
|---|---|---|---|---|---|---|
| K01 | ASLR | `sysctl kernel.randomize_va_space` | `2` | Dificulta los exploits de corrupción de memoria | 1.5.1 ASLR enabled |
| K02 | ptrace restringido | `sysctl kernel.yama.ptrace_scope` | `>= 1` | Un proceso comprometido no puede leer otros procesos | 1.5.2 ptrace_scope restricted |
| K03 | Sin volcados de núcleo de programas SUID | `sysctl fs.suid_dumpable` | `0` | Los volcados pueden contener secretos | 1.5.3 core dumps restricted |
| K04 | SYN cookies | `sysctl net.ipv4.tcp_syncookies` | `1` | Resiste inundaciones SYN | 3.3.10 tcp syn cookies enabled |
| K05 | Filtrado de ruta inversa | `sysctl net.ipv4.conf.all.rp_filter` | `1` | Descarta direcciones de origen falsificadas | 3.3.7 reverse path filtering |
| K06 | Enrutamiento de origen rechazado | `sysctl net.ipv4.conf.all.accept_source_route` | `0` | Impide rutas elegidas por el atacante | 3.3.8 source routed packets |
| K07 | Redirecciones ICMP rechazadas | `sysctl net.ipv4.conf.all.accept_redirects` | `0` | Impide el envenenamiento de rutas | 3.3.5 icmp redirects not accepted |
| K08 | Redirecciones ICMP no enviadas | `sysctl net.ipv4.conf.all.send_redirects` | `0` | Un host no es un router | 3.3.2 packet redirect sending disabled |
| K09 | Los paquetes martian se registran | `sysctl net.ipv4.conf.all.log_martians` | `1` | La suplantación deja rastro | 3.3.9 suspicious packets logged |
| K10 | ICMP broadcast ignorado | `sysctl net.ipv4.icmp_echo_ignore_broadcasts` | `1` | Sin amplificación (smurf) | 3.3.4 broadcast icmp requests ignored |
| K11 | Errores ICMP falsos ignorados | `sysctl net.ipv4.icmp_ignore_bogus_error_responses` | `1` | Ruido en los registros y abuso | 3.3.3 bogus icmp responses ignored |
| K12 | `dmesg` y punteros del kernel restringidos | `sysctl kernel.dmesg_restrict kernel.kptr_restrict` | `1`, `>= 1` | Oculta las direcciones usadas para construir exploits | (extra, no es un elemento CIS numerado) |
| K14 | AppArmor cargado | `cat /sys/module/apparmor/parameters/enabled` | `Y` | Control de acceso obligatorio para los servicios confinados | 1.3.1.1 to 1.3.1.2 AppArmor installed and enabled |
| K15 | Todos los perfiles de AppArmor en modo enforce | `sudo aa-status --complaining` | `0` | El modo complain solo registra | 1.3.1.4 all AppArmor profiles enforcing |

## 5. Registro y auditoría

| ID | Qué comprobar | Comando (solo lectura) | Esperado | Por qué importa | CIS |
|---|---|---|---|---|---|---|
| L01 | journald en ejecución | `systemctl is-active systemd-journald` | `active` | Fuente base de registros | 6.1.1.1 journald enabled and active |
| L02 | El journal es persistente | `ls -d /var/log/journal` | existe | Los registros sobreviven a un reinicio, incluido el posterior a un incidente | 6.1.2.4 journald Storage |
| L03 | rsyslog en ejecución | `systemctl is-active rsyslog` | `active` | Registros de texto clásicos (`auth.log`) | 6.1.3.2 rsyslog enabled and active |
| L04 | auditd instalado | `dpkg -s auditd` | instalado | Rastro de auditoría a nivel de kernel (ejecución, cambios de archivos y de privilegios) | 6.2.1.1 auditd packages installed |
| L05 | auditd en ejecución | `systemctl is-active auditd` | `active` | Lo mismo | 6.2.1.2 auditd enabled and active |
| L06 | Monitorización de integridad de archivos | `dpkg -s aide` | instalado, programado | Detecta binarios y configuraciones modificados | 6.3.1 AIDE installed, 6.3.2 integrity regularly checked |
| L07 | Los registros salen del host | `grep -rE '@@?' /etc/rsyslog.conf /etc/rsyslog.d` | un destino remoto | Un atacante con root puede borrar los registros locales | 6.1.3.6 rsyslog sends to a remote log host |
| L08 | Existe el registro de autenticación | `ls /var/log/auth.log` | existe | Fuente para detectar fuerza bruta | 6.1.3.5 rsyslog logging configured |
| L09 | Rotación de logs programada | `systemctl is-enabled logrotate.timer` | `enabled` | Evita un disco lleno | 6.1.3.8 logrotate configured |
| L10 | Bloqueo automático de orígenes de fuerza bruta | `systemctl is-active fail2ban` | `active` | Reduce el ruido de los escáneres SSH | (no está en CIS; control habitual) |

## 6. Actualizaciones

| ID | Qué comprobar | Comando (solo lectura) | Esperado | Por qué importa | CIS |
|---|---|---|---|---|---|---|
| U01 | Actualizaciones de seguridad desatendidas | `systemctl is-active unattended-upgrades; grep Unattended /etc/apt/apt.conf.d/20auto-upgrades` | active, `"1"` | Aplica parches sin esperar a una persona | 1.2.2.1 updates and patches installed |
| U02 | Sin actualizaciones de seguridad pendientes | `apt-get -s dist-upgrade \| grep '^Inst' \| grep -ci security` | `0` | CVE conocidos sin cerrar | 1.2.2.1 updates and patches installed |
| U03 | No hay reinicio pendiente | `test -f /var/run/reboot-required` | el archivo no existe | Un arreglo del kernel no está activo hasta el reinicio | 1.2.2.1 |
| U04 | Se ejecuta el kernel instalado más reciente | `uname -r` frente a `ls /boot/vmlinuz-*` | iguales | Lo mismo | 1.2.2.1 |
| U05 | Los repositorios y las claves GPG son los esperados | `apt-cache policy`, `ls /etc/apt/sources.list.d` | solo las fuentes previstas | Integridad de la cadena de suministro | 1.2.1.1 GPG keys configured, 1.2.1.2 repositories configured |

## 7. Contenedores Docker

Agregado sobre todos los contenedores en ejecución (`check.sh` imprime `bad/total`).

| ID | Qué comprobar | Comando (solo lectura) | Esperado | Por qué importa | Docker Benchmark |
|---|---|---|---|---|---|---|
| D01 | No hay contenedores privilegiados | `docker inspect -f '{{.HostConfig.Privileged}}' $(docker ps -q)` | todos `false` | Privilegiado significa casi root en el host | 5.5 privileged containers not used |
| D02 | El socket de Docker no está montado en lectura-escritura | `docker inspect -f '{{range .Mounts}}{{.Source}} {{.RW}}{{end}}' ...` | ninguno | El socket es root en el host | 5.32 Docker socket not mounted inside containers |
| D03 | `no-new-privileges` | `docker inspect -f '{{.HostConfig.SecurityOpt}}' ...` | `[no-new-privileges:true]` | Bloquea la escalada mediante setuid | 5.26 restricted from acquiring additional privileges |
| D04 | Capacidades eliminadas | `docker inspect -f '{{.HostConfig.CapDrop}}' ...` | `[ALL]` + `CapAdd` mínimo | Mínimo privilegio | 5.4 kernel capabilities restricted |
| D05 | Sistema de archivos raíz de solo lectura | `docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' ...` | `true` | Limita la persistencia de un compromiso | 5.13 root filesystem mounted read only |
| D06 | No se comparte la red del host | `docker inspect -f '{{.HostConfig.NetworkMode}}' ...` | no `host` | Se salta el aislamiento de red | 5.10 host network namespace not shared |
| D07 | Límites de memoria | `docker inspect -f '{{.HostConfig.Memory}}' ...` | `> 0` | Un contenedor no puede agotar el host | 5.11 memory usage limited |
| D08 | Puertos publicados vinculados a una dirección concreta | `docker inspect -f '{{.HostConfig.PortBindings}}' ...` | no `0.0.0.0` | Reduce la exposición; ufw y DOCKER-USER son la segunda capa | 5.14 incoming traffic bound to a specific interface |
| D09 | Healthchecks | `docker inspect -f '{{.State.Health}}' ...` | presentes | La orquestación y las alertas saben qué está roto | 4.6 HEALTHCHECK added to images |
| D10 | Usuario no root | `docker inspect -f '{{.Config.User}}' ...` | definido | Una fuga del contenedor empieza como usuario sin privilegios | 4.1 a user for the container created |
| D11 | Los namespaces PID e IPC del host no se comparten | `docker inspect -f '{{.HostConfig.PidMode}} {{.HostConfig.IpcMode}}' ...` | no `host` | Aislamiento de procesos y de memoria | 5.16 host process namespace, 5.17 host IPC namespace |
| D12 | Pocos usuarios en el grupo `docker` | `getent group docker` | mínimo | La pertenencia equivale a root | 1.1.2 only trusted users control the daemon |
| D13 | Permisos del socket | `stat -c '%a %U:%G' /var/run/docker.sock` | `660 root:docker` | Limita quién puede hablar con el demonio | 3.x socket and service file permissions |
| D14 | `live-restore` | `grep live-restore /etc/docker/daemon.json` | `true` | Los contenedores sobreviven a un reinicio del demonio | 2.15 live restore enabled |
| D15 | `no-new-privileges` a nivel de demonio | `grep no-new-privileges /etc/docker/daemon.json` | `true` | Valor seguro por defecto para contenedores nuevos | 2.14 containers restricted from acquiring new privileges |
| D16 | Rotación de logs de contenedores | `grep log- /etc/docker/daemon.json` | driver y `max-size` | Evita discos llenos | 2.13 centralized and remote logging |

## Fuera del alcance del script

Estos requieren un reinicio, un cambio o una decisión fuera de una auditoría de solo lectura:

- Particiones separadas y opciones de montaje para `/tmp`, `/var`, `/home` (1.1.2.x), contraseña del gestor de arranque (1.4) y banners de advertencia (1.6).
- Archivos escribibles por todos, archivos sin propietario e inventario SUID/SGID (7.1.11 a 7.1.13): los escaneos completos del sistema de archivos son lentos en un host ocupado.
- Ajustes de calidad de contraseñas dentro de PAM (5.3.2.3) una vez instalado `libpam-pwquality` (A13).
- Docker: modo rootless (2.1), remapeo de user namespaces, perfil seccomp personalizado (2.17), content trust (4.5) y escaneo de CVE por imagen.
- Configuración del router, DNS y túneles: ver los repositorios complementarios `homelab-dns-network` y `homelab-docker-hardening`.
