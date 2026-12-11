import asyncio
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel

from src.pvwa_client import PVWAClient
from src.engine import SafeScanEngine
from src.report import ReportBuilder

VERSION = "1.0.0"

app = typer.Typer(
    name="safescan",
    help="Audita safes de CyberArk y detecta cuentas sin rotar, safes huérfanos y permisos excesivos.",
    no_args_is_help=True,
)

console = Console()


class AuthType(str, Enum):
    cyberark = "cyberark"
    ldap = "ldap"
    radius = "radius"


class ReportFormat(str, Enum):
    table = "table"
    json = "json"
    html = "html"


@app.command()
def mock(
    host: str = typer.Option("127.0.0.1", help="Interfaz de escucha del mock server."),
    port: int = typer.Option(8000, help="Puerto de escucha del mock server."),
) -> None:
    """Arranca el mock server local que emula la API del PVWA."""
    import uvicorn

    console.print(Panel.fit(
        f"SafeScan Mock Server v{VERSION}\nURL: http://{host}:{port}\n"
        "Endpoints: /API/auth, /API/Safes, /API/Accounts, /API/Safes/{safe}/Members",
        title="mock",
        border_style="cyan",
    ))
    console.print("[green]Iniciando servidor...[/green] pulsa Ctrl+C para detenerlo.")
    uvicorn.run("src.mock_server:app", host=host, port=port)


@app.command()
def auth(
    pvwa_url: str = typer.Option(..., "--pvwa-url", help="URL base del PVWA (https://pvwa.ejemplo.com)"),
    username: str = typer.Option(..., "--username", help="Usuario de CyberArk."),
    password: str = typer.Option(
        ...,
        "--password",
        help="Contraseña del usuario.",
        prompt="Contraseña",
        hide_input=True,
    ),
    auth_type: AuthType = typer.Option(AuthType.cyberark, "--auth-type", help="Método de autenticación."),
) -> None:
    """Autentica contra el PVWA y muestra el token resultante."""
    async def _run() -> str:
        client = PVWAClient(base_url=pvwa_url)
        return await client.authenticate(username=username, password=password, auth_type=auth_type.value)

    try:
        with console.status("[cyan]Autenticando contra el PVWA..."):
            token = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001
        console.print(f"[bold red]Error de autenticación:[/bold red] {exc}")
        raise typer.Exit(code=1)

    console.print(Panel(token, title="Token de sesión", border_style="green"))


@app.command()
def audit(
    pvwa_url: str = typer.Option(..., "--pvwa-url", help="URL base del PVWA."),
    token: str = typer.Option(..., "--token", help="Token de sesión obtenido con el comando auth."),
    rotation_days: int = typer.Option(90, "--rotation-days", help="Umbral de días sin rotación."),
    prod_pattern: str = typer.Option("prod|Prod|PROD", "--prod-pattern", help="Patrón regex para safes de producción."),
    report_format: ReportFormat = typer.Option(ReportFormat.table, "--format", help="Formato de salida."),
    output: Optional[Path] = typer.Option(None, "--output", help="Fichero de salida opcional."),
) -> None:
    """Ejecuta la auditoría completa de safes y cuentas."""
    async def _run():
        engine = SafeScanEngine(
            base_url=pvwa_url,
            token=token,
            rotation_days=rotation_days,
            prod_pattern=prod_pattern,
        )
        return await engine.run_audit()

    try:
        with console.status("[cyan]Recolectando safes y cuentas del PVWA..."):
            findings = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001
        console.print(f"[bold red]Error durante la auditoría:[/bold red] {exc}")
        raise typer.Exit(code=1)

    builder = ReportBuilder(findings=findings)
    rendered = builder.render(fmt=report_format.value)

    if output is not None:
        output.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Informe guardado en[/green] {output}")
    else:
        console.print(rendered)

    risk = builder.global_risk()
    color = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "orange1", "CRITICAL": "red"}.get(risk, "white")
    console.print(f"\nNivel de riesgo global: [bold {color}]{risk}[/bold {color}]")


if __name__ == "__main__":
    app()
