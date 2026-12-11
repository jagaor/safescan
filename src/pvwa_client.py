"""Cliente asíncrono para la API REST de PVWA (CyberArk).

Autor: Javier Garrido Ortiz
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx
from pydantic import BaseModel, HttpUrl, field_validator

logger = logging.getLogger(__name__)


class PVWAError(Exception):
    """Error genérico de comunicación con PVWA."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class _BaseURLModel(BaseModel):
    """Valida que base_url sea una URL HTTP/HTTPS válida."""

    base_url: HttpUrl

    @field_validator("base_url")
    @classmethod
    def _strip_trailing_slash(cls, v: HttpUrl) -> HttpUrl:
        # HttpUrl normaliza la barra final; aseguramos que no quede duplicada
        return v


class PVWAClient:
    """Cliente HTTP asíncrono para la API de PVWA.

    Encapsula autenticación, listado de safes, miembros y cuentas.
    Incluye reintentos con backoff simple ante errores transitorios.
    """

    def __init__(self, base_url: str, timeout: int = 30, retries: int = 2) -> None:
        # Validación con pydantic 2
        validated = _BaseURLModel(base_url=base_url)
        self.base_url = str(validated.base_url).rstrip("/")
        self.timeout = timeout
        self.retries = retries
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=httpx.Timeout(self.timeout),
                verify=True,
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _request(
        self,
        method: str,
        path: str,
        token: str | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Realiza una petición con reintentos y backoff exponencial simple."""
        client = await self._get_client()
        headers = kwargs.pop("headers", {})
        if token:
            headers["Authorization"] = token

        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                response = await client.request(method, path, headers=headers, **kwargs)
                response.raise_for_status()
                return response
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                # No reintentar en errores de cliente (4xx) salvo 429
                if 400 <= status < 500 and status != 429:
                    raise PVWAError(
                        f"Error HTTP {status} en {method} {path}: {exc.response.text}",
                        status_code=status,
                    ) from exc
                last_exc = exc
            except (httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                last_exc = exc

            if attempt < self.retries:
                backoff = 0.5 * (2**attempt)
                logger.warning(
                    "Reintento %d/%d para %s %s en %.1fs",
                    attempt + 1,
                    self.retries,
                    method,
                    path,
                    backoff,
                )
                await asyncio.sleep(backoff)

        raise PVWAError(
            f"Fallo tras {self.retries + 1} intentos en {method} {path}: {last_exc}"
        ) from last_exc

    async def authenticate(
        self, username: str, password: str, auth_type: str = "CyberArk"
    ) -> str:
        """Autentica contra PVWA y devuelve el token raw."""
        path = f"/API/auth/{auth_type}/Logon"
        payload = {"username": username, "password": password}
        response = await self._request("POST", path, json=payload)
        data = response.json()
        token = data.get("CyberArkLogonResult")
        if not token:
            raise PVWAError("Respuesta de Logon sin CyberArkLogonResult")
        return token

    async def logoff(self, token: str) -> None:
        """Cierra la sesión en PVWA."""
        await self._request("POST", "/API/auth/Logoff", token=token)

    async def get_safes(self, token: str) -> list[dict[str, Any]]:
        """Devuelve la lista de safes visibles para el token."""
        response = await self._request(
            "GET", "/API/Safes", token=token, params={"limit": 1000}
        )
        data = response.json()
        return data.get("value", [])

    async def get_safe_members(self, token: str, safe_name: str) -> list[dict[str, Any]]:
        """Devuelve los miembros de un safe concreto."""
        path = f"/API/Safes/{safe_name}/Members"
        response = await self._request("GET", path, token=token)
        data = response.json()
        return data.get("value", [])

    async def get_accounts(self, token: str, safe_name: str) -> list[dict[str, Any]]:
        """Devuelve las cuentas contenidas en un safe."""
        params = {"filter": f"safeName eq {safe_name}", "limit": 1000}
        response = await self._request("GET", "/API/Accounts", token=token, params=params)
        data = response.json()
        return data.get("value", [])
