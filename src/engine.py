import asyncio
import logging
from typing import List, Optional

from pvwa_client import PVWAClient
from models import SafeInfo, AccountInfo, SafeMember, Finding, AuditReport, RiskLevel
from detectors import OrphanSafeDetector, RotationStalenessChecker, ExcessivePermissionsAnalyzer

logger = logging.getLogger(__name__)


class SafeScanEngine:
    """Orquestador principal de la auditoría de safes de CyberArk."""

    def __init__(self, client: PVWAClient, token: str, rotation_days: int, prod_pattern: str):
        self.client = client
        self.token = token
        self.rotation_days = rotation_days
        self.prod_pattern = prod_pattern
        self.orphan_detector = OrphanSafeDetector()
        self.rotation_checker = RotationStalenessChecker()
        self.permissions_analyzer = ExcessivePermissionsAnalyzer()

    async def run_audit(self) -> AuditReport:
        """Ejecuta la auditoría completa y devuelve un informe agregado."""
        logger.info("Iniciando auditoría de safes")

        # 1. Obtener todos los safes
        raw_safes = await self.client.get_safes(self.token)
        safes: List[SafeInfo] = [SafeInfo(**s) for s in raw_safes]
        logger.info("Obtenidos %d safes", len(safes))

        # 2. Obtener miembros y cuentas en paralelo para cada safe
        async def fetch_details(safe: SafeInfo):
            members_task = self.client.get_safe_members(self.token, safe.safe_name)
            accounts_task = self.client.get_safe_accounts(self.token, safe.safe_name)
            members_raw, accounts_raw = await asyncio.gather(members_task, accounts_task)
            members = [SafeMember(**m) for m in members_raw]
            accounts = [AccountInfo(**a) for a in accounts_raw]
            return safe, members, accounts

        details = await asyncio.gather(*(fetch_details(s) for s in safes))

        # 3. Ejecutar detectores
        all_findings: List[Finding] = []
        for safe, members, accounts in details:
            # Detector de safes huérfanos
            orphan_findings = self.orphan_detector.check(safe, members)
            all_findings.extend(orphan_findings)

            # Detector de cuentas sin rotar
            for account in accounts:
                finding = self.rotation_checker.check(account, self.rotation_days)
                if finding:
                    all_findings.append(finding)

            # Detector de permisos excesivos
            for member in members:
                finding = self.permissions_analyzer.check(safe, member, self.prod_pattern)
                if finding:
                    all_findings.append(finding)

        logger.info("Total de hallazgos: %d", len(all_findings))

        # 4. Calcular riesgo global
        global_risk = self._calculate_risk(all_findings)

        # 5. Construir y devolver el informe
        report = AuditReport(
            findings=all_findings,
            global_risk=global_risk,
            total_safes=len(safes),
            total_accounts=sum(len(accs) for _, _, accs in details),
        )
        logger.info("Auditoría completada. Riesgo global: %s", global_risk)
        return report

    def _calculate_risk(self, findings: List[Finding]) -> RiskLevel:
        """Determina el nivel de riesgo global a partir de los hallazgos."""
        high_findings = [f for f in findings if f.severity == "HIGH"]
        if len(high_findings) > 5:
            return RiskLevel.CRITICAL

        # Riesgo alto si coexisten hallazgos de los tres tipos
        types = {f.finding_type for f in findings}
        if {"ORPHAN", "UNROTATED", "EXCESSIVE"}.issubset(types):
            return RiskLevel.HIGH

        if any(f.severity == "HIGH" for f in findings):
            return RiskLevel.HIGH

        if any(f.severity == "MEDIUM" for f in findings):
            return RiskLevel.MEDIUM

        return RiskLevel.LOW
