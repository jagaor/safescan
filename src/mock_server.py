"""Mock server de PVWA para SafeScan.

Reproduce los endpoints principales de la API REST de CyberArk PVWA con datos
ficticios embebidos, permitiendo ejecutar la herramienta sin necesidad de una
licencia real. Se arranca con `python src/main.py mock`.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import Response

app = FastAPI(title="SafeScan Mock PVWA", version="1.0.0")

# Token ficticio que devuelve el mock en cualquier autenticación exitosa.
MOCK_TOKEN = "demo-token-mock-2026"

# Fecha de referencia para calcular last_modified_time de las cuentas.
_NOW = datetime(2026, 1, 15, 12, 0, 0)


def _iso_days_ago(days: int) -> str:
    """Devuelve una fecha ISO 8601 situada `days` días en el pasado."""
    return (_NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


# 12 safes ficticios. Tres de ellos no tienen ningún miembro con rol Owner.
MOCK_SAFES: list[dict[str, Any]] = [
    {"safeName": "Finance-Prod", "description": "Cuentas de producción financiera", "managingCPM": "CPM-Prod", "numberOfAccounts": 8},
    {"safeName": "Infra-Prod", "description": "Cuentas de infraestructura productiva", "managingCPM": "CPM-Prod", "numberOfAccounts": 9},
    {"safeName": "HR-Credentials", "description": "Cuentas de recursos humanos", "managingCPM": "CPM-Corp", "numberOfAccounts": 4},
    {"safeName": "Legacy-Unix", "description": "Cuentas Unix heredadas", "managingCPM": "CPM-Legacy", "numberOfAccounts": 5},
    {"safeName": "OldApps-Vault", "description": "Aplicaciones antiguas", "managingCPM": "CPM-Legacy", "numberOfAccounts": 3},
    {"safeName": "DevOps-Tools", "description": "Herramientas de CI/CD", "managingCPM": "CPM-Dev", "numberOfAccounts": 6},
    {"safeName": "DBA-Core", "description": "Cuentas de bases de datos críticas", "managingCPM": "CPM-Prod", "numberOfAccounts": 4},
    {"safeName": "Network-Devices", "description": "Dispositivos de red", "managingCPM": "CPM-Net", "numberOfAccounts": 3},
    {"safeName": "Cloud-Admins", "description": "Administradores cloud", "managingCPM": "CPM-Cloud", "numberOfAccounts": 2},
    {"safeName": "Backup-Svc", "description": "Cuentas de backup", "managingCPM": "CPM-Corp", "numberOfAccounts": 1},
    {"safeName": "Test-Sandbox", "description": "Entorno de pruebas", "managingCPM": "CPM-Dev", "numberOfAccounts": 1},
    {"safeName": "Audit-ReadOnly", "description": "Acceso de auditoría", "managingCPM": "CPM-Corp", "numberOfAccounts": 1},
]


# 47 cuentas ficticias. Nueve de ellas superan los 90 días sin rotación.
MOCK_ACCOUNTS: list[dict[str, Any]] = [
    # Finance-Prod (8 cuentas, 2 obsoletas)
    {"id": "1001", "name": "svc_oracle", "safeName": "Finance-Prod", "platformId": "Oracle", "lastModifiedTime": _iso_days_ago(452)},
    {"id": "1002", "name": "svc_sap", "safeName": "Finance-Prod", "platformId": "SAP", "lastModifiedTime": _iso_days_ago(12)},
    {"id": "1003", "name": "admin_fin", "safeName": "Finance-Prod", "platformId": "WinDomain", "lastModifiedTime": _iso_days_ago(45)},
    {"id": "1004", "name": "svc_billing", "safeName": "Finance-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(120)},
    {"id": "1005", "name": "db_finance", "safeName": "Finance-Prod", "platformId": "Oracle", "lastModifiedTime": _iso_days_ago(30)},
    {"id": "1006", "name": "svc_payroll", "safeName": "Finance-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(8)},
    {"id": "1007", "name": "admin_erp", "safeName": "Finance-Prod", "platformId": "WinDomain", "lastModifiedTime": _iso_days_ago(60)},
    {"id": "1008", "name": "svc_audit_fin", "safeName": "Finance-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(200)},
    # Infra-Prod (9 cuentas, 2 obsoletas)
    {"id": "2001", "name": "root_linux01", "safeName": "Infra-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(95)},
    {"id": "2002", "name": "root_linux02", "safeName": "Infra-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(15)},
    {"id": "2003", "name": "svc_ansible", "safeName": "Infra-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(7)},
    {"id": "2004", "name": "svc_jenkins", "safeName": "Infra-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(130)},
    {"id": "2005", "name": "admin_vcenter", "safeName": "Infra-Prod", "platformId": "VMware", "lastModifiedTime": _iso_days_ago(22)},
    {"id": "2006", "name": "svc_backup", "safeName": "Infra-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(50)},
    {"id": "2007", "name": "admin_nagios", "safeName": "Infra-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(10)},
    {"id": "2008", "name": "svc_docker", "safeName": "Infra-Prod", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(5)},
    {"id": "2009", "name": "admin_k8s", "safeName": "Infra-Prod", "platformId": "Kubernetes", "lastModifiedTime": _iso_days_ago(40)},
    # HR-Credentials (4 cuentas, 1 obsoleta)
    {"id": "3001", "name": "svc_hr", "safeName": "HR-Credentials", "platformId": "WinDomain", "lastModifiedTime": _iso_days_ago(110)},
    {"id": "3002", "name": "admin_hr", "safeName": "HR-Credentials", "platformId": "WinDomain", "lastModifiedTime": _iso_days_ago(20)},
    {"id": "3003", "name": "svc_talent", "safeName": "HR-Credentials", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(35)},
    {"id": "3004", "name": "db_hr", "safeName": "HR-Credentials", "platformId": "Oracle", "lastModifiedTime": _iso_days_ago(70)},
    # Legacy-Unix (5 cuentas, 1 obsoleta)
    {"id": "4001", "name": "root_legacy01", "safeName": "Legacy-Unix", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(300)},
    {"id": "4002", "name": "root_legacy02", "safeName": "Legacy-Unix", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(25)},
    {"id": "4003", "name": "svc_legacy", "safeName": "Legacy-Unix", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(80)},
    {"id": "4004", "name": "admin_legacy", "safeName": "Legacy-Unix", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(55)},
    {"id": "4005", "name": "db_legacy", "safeName": "Legacy-Unix", "platformId": "Oracle", "lastModifiedTime": _iso_days_ago(18)},
    # OldApps-Vault (3 cuentas, 1 obsoleta)
    {"id": "5001", "name": "svc_oldapp", "safeName": "OldApps-Vault", "platformId": "WinDomain", "lastModifiedTime": _iso_days_ago(180)},
    {"id": "5002", "name": "admin_oldapp", "safeName": "OldApps-Vault", "platformId": "WinDomain", "lastModifiedTime": _iso_days_ago(28)},
    {"id": "5003", "name": "db_oldapp", "safeName": "OldApps-Vault", "platformId": "Oracle", "lastModifiedTime": _iso_days_ago(65)},
    # DevOps-Tools (6 cuentas, 1 obsoleta)
    {"id": "6001", "name": "svc_gitlab", "safeName": "DevOps-Tools", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(100)},
    {"id": "6002", "name": "svc_terraform", "safeName": "DevOps-Tools", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(9)},
    {"id": "6003", "name": "svc_argo", "safeName": "DevOps-Tools", "platformId": "Kubernetes", "lastModifiedTime": _iso_days_ago(14)},
    {"id": "6004", "name": "svc_helm", "safeName": "DevOps-Tools", "platformId": "Kubernetes", "lastModifiedTime": _iso_days_ago(3)},
    {"id": "6005", "name": "svc_prometheus", "safeName": "DevOps-Tools", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(42)},
    {"id": "6006", "name": "svc_grafana", "safeName": "DevOps-Tools", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(33)},
    # DBA-Core (4 cuentas, 1 obsoleta)
    {"id": "7001", "name": "sys_ora01", "safeName": "DBA-Core", "platformId": "Oracle", "lastModifiedTime": _iso_days_ago(140)},
    {"id": "7002", "name": "sys_ora02", "safeName": "DBA-Core", "platformId": "Oracle", "lastModifiedTime": _iso_days_ago(11)},
    {"id": "7003", "name": "sys_sql01", "safeName": "DBA-Core", "platformId": "MSSQL", "lastModifiedTime": _iso_days_ago(27)},
    {"id": "7004", "name": "sys_pg01", "safeName": "DBA-Core", "platformId": "PostgreSQL", "lastModifiedTime": _iso_days_ago(48)},
    # Network-Devices (3 cuentas, 0 obsoletas)
    {"id": "8001", "name": "admin_cisco", "safeName": "Network-Devices", "platformId": "Cisco", "lastModifiedTime": _iso_days_ago(19)},
    {"id": "8002", "name": "admin_juniper", "safeName": "Network-Devices", "platformId": "Juniper", "lastModifiedTime": _iso_days_ago(31)},
    {"id": "8003", "name": "admin_fortinet", "safeName": "Network-Devices", "platformId": "Fortinet", "lastModifiedTime": _iso_days_ago(6)},
    # Cloud-Admins (2 cuentas, 0 obsoletas)
    {"id": "9001", "name": "aws_admin", "safeName": "Cloud-Admins", "platformId": "AWS", "lastModifiedTime": _iso_days_ago(13)},
    {"id": "9002", "name": "azure_admin", "safeName": "Cloud-Admins", "platformId": "Azure", "lastModifiedTime": _iso_days_ago(17)},
    # Backup-Svc (1 cuenta, 0 obsoletas)
    {"id": "10001", "name": "svc_veeam", "safeName": "Backup-Svc", "platformId": "WinDomain", "lastModifiedTime": _iso_days_ago(21)},
    # Test-Sandbox (1 cuenta, 0 obsoletas)
    {"id": "11001", "name": "test_user", "safeName": "Test-Sandbox", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(4)},
    # Audit-ReadOnly (1 cuenta, 0 obsoletas)
    {"id": "12001", "name": "audit_ro", "safeName": "Audit-ReadOnly", "platformId": "Unix", "lastModifiedTime": _iso_days_ago(2)},
]


# 63 miembros ficticios. Cuatro de ellos tienen combinaciones peligrosas en
# safes cuyo nombre contiene 'prod'.
MOCK_MEMBERS: list[dict[str, Any]] = [
    # Finance-Prod (8 miembros, 2 con permisos excesivos)
    {"safeName": "Finance-Prod", "memberName": "User1", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Finance-Prod", "memberName": "User2", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Finance-Prod", "memberName": "User3", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": True, "manageSafeMembers": True, "delete": True}},
    {"safeName": "Finance-Prod", "memberName": "User4", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Finance-Prod", "memberName": "Group1", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Finance-Prod", "memberName": "Group2", "memberType": "Group", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Finance-Prod", "memberName": "User5", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": True, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Finance-Prod", "memberName": "User6", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": False, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # Infra-Prod (9 miembros, 2 con permisos excesivos)
    {"safeName": "Infra-Prod", "memberName": "User7", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Infra-Prod", "memberName": "User8", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Infra-Prod", "memberName": "User9", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": True, "manageSafeMembers": True, "delete": True}},
    {"safeName": "Infra-Prod", "memberName": "User10", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Infra-Prod", "memberName": "Group3", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Infra-Prod", "memberName": "Group4", "memberType": "Group", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Infra-Prod", "memberName": "User11", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": True, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Infra-Prod", "memberName": "User12", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": False, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Infra-Prod", "memberName": "User13", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # HR-Credentials (4 miembros, sin Owner)
    {"safeName": "HR-Credentials", "memberName": "User14", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "HR-Credentials", "memberName": "User15", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "HR-Credentials", "memberName": "Group5", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "HR-Credentials", "memberName": "User16", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # Legacy-Unix (5 miembros, sin Owner)
    {"safeName": "Legacy-Unix", "memberName": "User17", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Legacy-Unix", "memberName": "User18", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Legacy-Unix", "memberName": "Group6", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Legacy-Unix", "memberName": "User19", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Legacy-Unix", "memberName": "User20", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # OldApps-Vault (3 miembros, sin Owner)
    {"safeName": "OldApps-Vault", "memberName": "User21", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "OldApps-Vault", "memberName": "User22", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "OldApps-Vault", "memberName": "Group7", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # DevOps-Tools (6 miembros)
    {"safeName": "DevOps-Tools", "memberName": "User23", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DevOps-Tools", "memberName": "User24", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DevOps-Tools", "memberName": "Group8", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DevOps-Tools", "memberName": "User25", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DevOps-Tools", "memberName": "User26", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DevOps-Tools", "memberName": "User27", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": True, "manageSafeMembers": False, "delete": False}},
    # DBA-Core (4 miembros)
    {"safeName": "DBA-Core", "memberName": "User28", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DBA-Core", "memberName": "User29", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DBA-Core", "memberName": "Group9", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "DBA-Core", "memberName": "User30", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # Network-Devices (3 miembros)
    {"safeName": "Network-Devices", "memberName": "User31", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Network-Devices", "memberName": "User32", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Network-Devices", "memberName": "Group10", "memberType": "Group", "permissions": {"useAccounts": True, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # Cloud-Admins (2 miembros)
    {"safeName": "Cloud-Admins", "memberName": "User33", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    {"safeName": "Cloud-Admins", "memberName": "User34", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": False, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # Backup-Svc (1 miembro)
    {"safeName": "Backup-Svc", "memberName": "User35", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # Test-Sandbox (1 miembro)
    {"safeName": "Test-Sandbox", "memberName": "User36", "memberType": "User", "permissions": {"useAccounts": True, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
    # Audit-ReadOnly (1 miembro)
    {"safeName": "Audit-ReadOnly", "memberName": "User37", "memberType": "User", "permissions": {"useAccounts": False, "retrieveAccounts": True, "listAccounts": True, "manageSafe": False, "manageSafeMembers": False, "delete": False}},
]


@app.get("/health")
async def health() -> dict[str, str]:
    """Endpoint de salud para comprobar que el mock está vivo."""
    return {"status": "ok"}


@app.post("/API/auth/cyberark/Logon")
async def logon_cyberark() -> dict[str, str]:
    """Autenticación CyberArk: acepta cualquier cuerpo y devuelve un token fijo."""
    return {"CyberArkLogonResult": MOCK_TOKEN}


@app.post("/API/auth/ldap/Logon")
async def logon_ldap() -> dict[str, str]:
    """Autenticación LDAP: mismo comportamiento que CyberArk."""
    return {"CyberArkLogonResult": MOCK_TOKEN}


@app.post("/API/auth/Logoff", status_code=200)
async def logoff() -> Response:
    """Cierre de sesión: responde 200 sin cuerpo."""
    return Response(status_code=200)


def _require_auth(authorization: str | None) -> None:
    """Lanza 401 si no se ha enviado la cabecera Authorization."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")


@app.get("/API/Safes")
async def list_safes(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Devuelve la lista completa de safes ficticios."""
    _require_auth(authorization)
    return {"value": MOCK_SAFES, "count": len(MOCK_SAFES)}


@app.get("/API/Safes/{safe_name}/Members")
async def list_safe_members(
    safe_name: str,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Devuelve los miembros de un safe concreto."""
    _require_auth(authorization)
    members = [m for m in MOCK_MEMBERS if m["safeName"] == safe_name]
    return {"value": members, "count": len(members)}


@app.get("/API/Accounts")
async def list_accounts(
    filter: str | None = Query(default=None, description="Filtro tipo 'safeName eq <nombre>'"),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Devuelve cuentas, opcionalmente filtradas por safeName."""
    _require_auth(authorization)
    accounts = MOCK_ACCOUNTS
    if filter:
        # Se soporta el formato estándar de PVWA: "safeName eq <valor>".
        parts = filter.split()
        if len(parts) == 3 and parts[0].lower() == "safename" and parts[1].lower() == "eq":
            target = parts[2]
            accounts = [a for a in accounts if a["safeName"] == target]
    return {"value": accounts, "count": len(accounts)}
