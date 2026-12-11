![banner](docs/banner.png)

## Arquitectura

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇬🇧 Read this in [English](README.en.md)

# SafeScan

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/release/python-3110/)

SafeScan audita los safes de CyberArk y detecta cuentas sin rotar, safes huérfanos y permisos excesivos a través de la API REST del PVWA. Sin agentes, sin base de datos, sin dependencias propietarias: solo un token y la API oficial.

## Motivación

En la mayoría de organizaciones el PVWA crece de forma orgánica durante años. Los equipos de PAM heredan cientos de safes creados por administradores que ya no están, cuentas privilegiadas que llevan más de un año sin rotar y combinaciones de permisos que, sumadas, permiten a un miembro de un safe borrar sus propios registros o extraer credenciales sin dejar rastro. Ninguna de estas tres situaciones genera una alerta por defecto en CyberArk.

SafeScan nace para dar visibilidad inmediata sobre esas tres clases de riesgo sin necesidad de desplegar componentes adicionales en el entorno PAM. Se ejecuta desde cualquier estación de trabajo con acceso al PVWA, produce un informe legible y puede integrarse en un pipeline de auditoría programada.

## Arquitectura

SafeScan se organiza en cuatro capas desacopladas que se comunican mediante estructuras Pydantic validadas.

```mermaid
flowchart LR
    CLI[CLI Typer] --> Client[PVWAClient httpx async]
    Client --> PVWA[(PVWA REST API)]
    Client --> Engine[Engine]
    Engine --> D1[OrphanSafeDetector]
    Engine --> D2[RotationStalenessChecker]
    Engine --> D3[ExcessivePermissionsAnalyzer]
    D1 --> Findings[List Finding]
    D2 --> Findings
    D3 --> Findings
    Findings --> Report[ReportBuilder]
    Report --> Out[Tabla Rich / JSON / HTML]
    Mock[Mock Server FastAPI] -.-> Client
```

- **Capa de presentación**: CLI construida con Typer que expone los comandos `audit`, `auth` y `mock`.
- **Capa de cliente**: `PVWAClient` sobre httpx async, con autenticación CyberArk / LDAP / RADIUS, reintentos y timeouts configurables.
- **Capa de análisis**: tres detectores independientes que emiten una lista tipada de `Finding`.
- **Capa de reporte**: `ReportBuilder` agrega hallazgos, calcula un nivel de riesgo global (LOW / MEDIUM / HIGH / CRITICAL) y renderiza en tabla Rich, JSON o HTML estático.

## Requisitos

- Python 3.11 o superior.
- Acceso de red al PVWA de CyberArk, o bien usar el modo mock incluido para demos y desarrollo.
- Un usuario con permisos de lectura sobre los safes a auditar. El comando `auth` soporta los tipos de autenticación `cyberark`, `ldap` y `radius`.

## Instalación

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

No se requieren variables de entorno obligatorias. Las credenciales se pasan siempre por línea de comandos o variables de entorno en tiempo de ejecución, nunca se persisten en disco.

## Uso rápido

### Arrancar el mock server

Levanta un PVWA simulado con datos ficticios embebidos. Útil para demos sin licencia de CyberArk.

```bash
python src/main.py mock --port 8000
```

El servidor expone los mismos endpoints que el PVWA real (`/API/auth/{type}/Logon`, `/API/Safes`, `/API/Accounts`, `/API/Safes/{safe}/Members`) con respuestas compatibles.

### Obtener un token

```bash
python src/main.py auth \
  --pvwa-url https://pvwa.example.com \
  --username auditor \
  --auth-type ldap
```

El comando solicita la contraseña de forma interactiva si no se pasa por variable de entorno `PVWA_PASSWORD`. Devuelve el token y su caducidad.

### Auditar safes

```bash
python src/main.py audit \
  --pvwa-url https://pvwa.example.com \
  --token "$PVWA_TOKEN" \
  --format table \
  --rotation-days 90 \
  --prod-pattern PROD
```

Opciones destacadas:

- `--format`: `table` (por defecto, salida Rich), `json` (integrable en pipelines) o `html` (informe estático autocontenido).
- `--rotation-days`: umbral en días para considerar una cuenta sin rotar. Por defecto 90.
- `--prod-pattern`: patrón de nombre de safe considerado producción. Por defecto `PROD`.

## Hallazgos detectados

### Safes huérfanos

Un safe se considera huérfano cuando no tiene ningún miembro con rol `Owner` activo. Esto ocurre tras rotaciones de personal, bajas no gestionadas o migraciones incompletas. El detector `OrphanSafeDetector` recorre los miembros de cada safe y descarta los que estén deshabilitados o sin el rol requerido.

### Cuentas sin rotar

`RotationStalenessChecker` compara el campo `lastModifiedTime` de cada cuenta con el umbral configurado en días. Las cuentas que superan el umbral se reportan con su antigüedad exacta. Es habitual encontrar cuentas de servicio con más de 365 días sin rotación en entornos heredados.

### Permisos excesivos

`ExcessivePermissionsAnalyzer` evalúa combinaciones de permisos peligrosas sobre safes que coinciden con el patrón de producción. Las combinaciones detectadas son:

| Combinación | Riesgo |
|---|---|
| `ManageSafeMembers` + `Delete` | Un miembro puede borrar safes y reasignar la propiedad |
| `UseAccounts` + `RetrieveAccounts` | Extracción directa de credenciales sin trazas adicionales |
| `ManageSafe` + `ManageSafeMembers` | Control total del ciclo de vida del safe |
| `UpdateAccountProperties` + `RetrieveAccounts` | Modificación de metadatos junto a extracción de secretos |
| `AddAccounts` + `Delete` | Inserción de cuentas señuelo y borrado de evidencias |

## Mapeo MITRE ATT&CK

Los hallazgos de SafeScan se corresponden con las siguientes técnicas del framework MITRE ATT&CK, útiles para justificar la auditoría ante equipos de detección y respuesta:

- **T1098 — Account Manipulation**: un safe con permisos `ManageSafeMembers` mal asignados permite a un atacante añadir cuentas propias o modificar miembros sin pasar por el proceso de aprobación.
- **T1555 — Credentials from Password Stores**: combinaciones como `UseAccounts` + `RetrieveAccounts` habilitan la extracción masiva de credenciales desde el almacén de CyberArk.
- **T1078 — Valid Accounts**: cuentas privilegiadas sin rotación incrementan la ventana de exposición de credenciales comprometidas y facilitan el movimiento lateral.

## Mock Server

El comando `mock` arranca un servidor FastAPI con uvicorn que replica fielmente los endpoints del PVWA real. Los datos ficticios incluyen safes de producción y no producción, cuentas con distintas antigüedades de rotación y miembros con combinaciones de permisos que disparan los tres detectores. Esto permite demostrar SafeScan sin disponer de una instancia de CyberArk y sirve como fixture para los tests de integración.

```bash
python src/main.py mock --port 8000 --host 127.0.0.1
```

Por defecto escucha en `127.0.0.1:8000`. Los tests de `tests/test_mock_server.py` verifican la compatibilidad de las respuestas con el cliente real.

## Tests

```bash
pytest -v
```

La suite cubre los tres detectores con casos límite (safe sin miembros, cuenta exactamente en el umbral, permisos parciales) y valida el contrato del mock server.

## Licencia

Distribuido bajo licencia MIT. Consulta el fichero [LICENSE](LICENSE) para el texto completo.

Autor: Javier Garrido Ortiz.
