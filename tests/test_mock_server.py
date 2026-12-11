import pytest
from starlette.testclient import TestClient

from src.mock_server import app


@pytest.fixture()
def client():
    """Cliente de test compartido para todos los tests del mock server."""
    with TestClient(app) as c:
        yield c


def test_logon_cyberark_returns_token(client):
    """POST /API/auth/cyberark/Logon devuelve 200 y un token en el cuerpo."""
    resp = client.post(
        "/API/auth/cyberark/Logon",
        json={"username": "auditor", "password": "Demo123!"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "CyberArkLogonResult" in data
    assert data["CyberArkLogonResult"].startswith("demo-token-")


def test_logoff_returns_200(client):
    """POST /API/auth/Logoff cierra sesión y responde 200."""
    resp = client.post("/API/auth/Logoff")
    assert resp.status_code == 200


def test_get_safes_without_auth_returns_401(client):
    """Sin cabecera Authorization el endpoint de safes devuelve 401."""
    resp = client.get("/API/Safes")
    assert resp.status_code == 401


def test_get_safes_returns_12(client):
    """Con token válido se listan los 12 safes ficticios."""
    resp = client.get(
        "/API/Safes",
        headers={"Authorization": "Bearer demo-token-mock-2026"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 12
    assert len(body["value"]) == 12


def test_get_members_hr_credentials(client):
    """El safe HR-Credentials no tiene ningún miembro con ManageSafeMembers."""
    resp = client.get(
        "/API/Safes/HR-Credentials/Members",
        headers={"Authorization": "Bearer demo-token-mock-2026"},
    )
    assert resp.status_code == 200
    miembros = resp.json()["value"]
    assert all(not m.get("ManageSafeMembers", False) for m in miembros)


def test_get_accounts_finance_prod(client):
    """El filtro por safeName devuelve al menos una cuenta de Finance-Prod."""
    resp = client.get(
        "/API/Accounts",
        params={"filter": "safeName eq Finance-Prod"},
        headers={"Authorization": "Bearer demo-token-mock-2026"},
    )
    assert resp.status_code == 200
    cuentas = resp.json()["value"]
    assert len(cuentas) >= 1
    assert all(c["safeName"] == "Finance-Prod" for c in cuentas)


def test_health_endpoint(client):
    """El endpoint de salud responde ok sin autenticación."""
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
