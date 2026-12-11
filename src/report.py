import json
from dataclasses import asdict
from enum import Enum
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from models import AuditReport, Finding, RiskLevel


class ReportBuilder:
    """Construye y renderiza informes de auditoría en varios formatos."""

    def __init__(self) -> None:
        self.console = Console()

    @staticmethod
    def _risk_color(level: RiskLevel) -> str:
        """Devuelve el color Rich asociado a un nivel de riesgo."""
        return {
            RiskLevel.LOW: "green",
            RiskLevel.MEDIUM: "yellow",
            RiskLevel.HIGH: "red",
            RiskLevel.CRITICAL: "bold red",
        }.get(level, "white")

    def render_table(self, report: AuditReport) -> None:
        """Imprime en consola una tabla resumen y otra de hallazgos detallados."""
        # Tabla resumen
        summary = Table(title="Resumen de auditoría SafeScan", show_header=True, header_style="bold")
        summary.add_column("Métrica", style="cyan")
        summary.add_column("Valor", justify="right")
        summary.add_row("Safes huérfanos", str(len([f for f in report.findings if f.kind == "orphan_safe"])))
        summary.add_row("Cuentas sin rotar", str(len([f for f in report.findings if f.kind == "stale_rotation"])))
        summary.add_row("Permisos excesivos", str(len([f for f in report.findings if f.kind == "excessive_permissions"])))
        summary.add_row("Riesgo global", f"[{self._risk_color(report.overall_risk)}]{report.overall_risk.value}[/]")
        self.console.print(summary)

        # Tabla de hallazgos detallados
        if not report.findings:
            self.console.print("[green]No se han encontrado hallazgos.[/green]")
            return

        details = Table(title="Hallazgos detallados", show_header=True, header_style="bold")
        details.add_column("Safe", style="magenta")
        details.add_column("Tipo")
        details.add_column("Sujeto")
        details.add_column("Detalle")
        details.add_column("Riesgo", justify="center")

        for finding in report.findings:
            color = self._risk_color(finding.risk)
            details.add_row(
                finding.safe_name,
                finding.kind,
                finding.subject or "-",
                finding.detail,
                f"[{color}]{finding.risk.value}[/]",
            )
        self.console.print(details)

    def render_json(self, report: AuditReport) -> str:
        """Serializa el informe a JSON, convirtiendo Enums a sus valores."""
        data = asdict(report)

        def _convert(obj: Any) -> Any:
            if isinstance(obj, Enum):
                return obj.value
            if isinstance(obj, dict):
                return {k: _convert(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_convert(item) for item in obj]
            return obj

        return json.dumps(_convert(data), indent=2, ensure_ascii=False)

    def render_html(self, report: AuditReport) -> str:
        """Genera un HTML estático con Bootstrap 5 embebido."""
        risk_class = {
            RiskLevel.LOW: "table-success",
            RiskLevel.MEDIUM: "table-warning",
            RiskLevel.HIGH: "table-danger",
            RiskLevel.CRITICAL: "table-danger",
        }

        rows = []
        for f in report.findings:
            css = risk_class.get(f.risk, "")
            rows.append(
                f"<tr class='{css}'><td>{f.safe_name}</td><td>{f.kind}</td>"
                f"<td>{f.subject or '-'}</td><td>{f.detail}</td><td>{f.risk.value}</td></tr>"
            )

        overall_css = risk_class.get(report.overall_risk, "")
        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <title>Informe SafeScan</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="container py-4">
    <h1 class="mb-4">Informe de auditoría SafeScan</h1>
    <div class="alert {overall_css}">Riesgo global: <strong>{report.overall_risk.value}</strong></div>
    <table class="table table-striped">
        <thead><tr><th>Safe</th><th>Tipo</th><th>Sujeto</th><th>Detalle</th><th>Riesgo</th></tr></thead>
        <tbody>
            {''.join(rows) if rows else '<tr><td colspan="5">Sin hallazgos</td></tr>'}
        </tbody>
    </table>
</body>
</html>"""
        return html

    def save(self, content: str, output: Path) -> None:
        """Escribe el contenido en el fichero de salida indicado."""
        output.write_text(content, encoding="utf-8")
