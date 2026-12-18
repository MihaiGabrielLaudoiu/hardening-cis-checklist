# hardening-cis-checklist

[English](README.md) | Español

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Ubuntu 24.04](https://img.shields.io/badge/Ubuntu-24.04%20LTS-E95420.svg)](https://documentation.ubuntu.com/server/)
[![CIS Benchmark](https://img.shields.io/badge/CIS-Ubuntu%2024.04%20%2B%20Docker-262626.svg)](https://www.cisecurity.org/cis-benchmarks)
[![shellcheck](https://github.com/MihaiGabrielLaudoiu/hardening-cis-checklist/actions/workflows/lint.yml/badge.svg)](https://github.com/MihaiGabrielLaudoiu/hardening-cis-checklist/actions/workflows/lint.yml)

## Qué es

Una checklist genérica de hardening para **Ubuntu Server 24.04 LTS con Docker**, en siete áreas (cuentas y SSH, red y
firewall, servicios, kernel y sysctl, registros y auditoría, actualizaciones, contenedores Docker), más un **script de solo
lectura** ([`check.sh`](check.sh)) que cualquiera puede ejecutar en su propio servidor y que muestra `PASS` / `FAIL` por
comprobación.

Cada punto indica qué comprobar, el comando de solo lectura, el resultado esperado, por qué importa y la sección CIS
correspondiente (solo número y título corto).

## Por qué

El hardening se mantiene mejor cuando es una lista que se puede ejecutar y no un documento que se lee una vez. El script
convierte la lista en una medición repetible: ejecutar, decidir por punto si corregir, aceptar (anotando el motivo) o
aplazar, y volver a ejecutar.

## Cómo usarla

1. Lee el área que te interese en [`docs/checklist.es.md`](docs/checklist.es.md) ([English](docs/checklist.md)).
2. Ejecuta el script en un host que administres:

   ```bash
   ./check.sh                 # todas las comprobaciones; las de sudo se omiten si no hay sudo -n
   ./check.sh --no-sudo       # como usuario normal; las que exigen root salen como SKIP
   ./check.sh --json          # un objeto JSON por línea, para un SIEM o un panel
   ssh admin@host 'bash -s' < check.sh    # ejecución remota sin copiar el fichero
   ```

3. Decide por punto: corregir, aceptar (anotando el motivo) o aplazar.

El script **no cambia nada**: no instala, no reinicia, no escribe. Lee `sshd -T`, `ufw status`, `sysctl`, `dpkg`,
`systemctl is-active`, `aa-status` y `docker inspect`. Las comprobaciones que necesitan root se marcan `[sudo]` y usan
`sudo -n` (no interactivo). Las de Docker necesitan el grupo `docker` o sudo. Algunos resultados dependen del rol del host:
por ejemplo, el reenvío IP debe estar activo en un host Docker, así que un `FAIL` ahí puede ser una excepción justificada.

```mermaid
flowchart LR
  B["CIS Benchmark<br/>(solo sección + título)"] --> C["Checklist<br/>docs/checklist.es.md"]
  C --> S["check.sh<br/>solo lectura"]
  S --> R["PASS / FAIL<br/>por punto"]
  R --> D{"Decisión"}
  D -->|"corregir"| F["Cambio en el host"]
  D -->|"aceptar"| A["Excepción documentada"]
  D -->|"aplazar"| P["Pendiente"]
  F --> S
```

## Mi uso

Ejecuto esta checklist en mi homelab. **No publico** los resultados concretos: una lista de los controles que un servidor
en producción no cumple es un mapa de reconocimiento, así que los hallazgos se mantienen privados hasta remediarlos. El plan
de remediación se apoya en un laboratorio Wazuh (agente, monitorización de integridad, reglas de auditd, alertas) para
verificar cada cambio antes y después. Cuando el trabajo esté hecho, podrá publicarse un resumen de lo que cambió.

## Qué no incluye

- **Texto del CIS.** Los benchmarks tienen copyright. Aquí solo se citan **números de sección y títulos cortos**. Los
  documentos se obtienen (gratis con registro) en <https://www.cisecurity.org/cis-benchmarks>. La numeración sigue CIS Ubuntu
  Linux 24.04 LTS v1.0.0 y los IDs de [docker-bench-security](https://github.com/docker/docker-bench-security) para Docker;
  puede variar en otras versiones, así que cótejala con la que tengas.
- **Datos ni resultados** de ningún host real.

## Documentación relacionada

- Documentación de Ubuntu Server: <https://documentation.ubuntu.com/server/>
- Seguridad en Ubuntu: <https://ubuntu.com/security>
- Guía de UFW: <https://help.ubuntu.com/community/UFW>
- Seguridad en Docker: <https://docs.docker.com/engine/security/>

## Ficheros

| Fichero | Para qué sirve |
|---|---|
| `docs/checklist.md`, `docs/checklist.es.md` | La checklist (EN, ES) |
| `check.sh` | Script de verificación de solo lectura |
| `.github/workflows/lint.yml` | ShellCheck en cada push |
| `SECURITY.md` | Cómo reportar un problema |

## Licencia

Documentación y script: [AGPL-3.0](LICENSE). Los CIS Benchmarks pertenecen al Center for Internet Security y no se
reproducen aquí.
