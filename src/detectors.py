from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from src.models import (
    AccountInfo,
    Finding,
    FindingType,
    RiskLevel,
    SafeInfo,
    SafeMember,
)


class OrphanSafeDetector:
    """Detecta safes huérfanos: aquellos sin ningún miembro con rol Owner funcional.

    Se considera Owner funcional a cualquier miembro (usuario o grupo) que tenga
    el permiso ManageSafeMembers activo, ya que es el permiso que permite
    administrar la pertenencia al safe.
    """

    @staticmethod
    def check(safe: SafeInfo, members: List[SafeMember]) -> Optional[Finding]:
        # Un safe sin miembros siempre es huérfano
        for member in members:
            if member.member_type not in ("User", "Group"):
                continue
            if member.permissions.get("ManageSafeMembers", False):
                return None

        # No hay ningún Owner funcional: construimos el hallazgo
        nombres = [m.member_name for m in members] if members else []
        detalle = (
            f"El safe '{safe.safe_name}' no tiene ningún miembro con permiso "
            f"ManageSafeMembers activo. Miembros actuales: {nombres or 'ninguno'}."
        )
        return Finding(
            finding_type=FindingType.ORPHAN_SAFE,
            risk_level=RiskLevel.HIGH,
            safe_name=safe.safe_name,
            detail=detalle,
        )


class RotationStalenessChecker:
    """Detecta cuentas cuya contraseña no se ha rotado en el umbral configurado."""

    @staticmethod
    def check(account: AccountInfo, rotation_days: int) -> Optional[Finding]:
        last_modified = account.secret_management.last_modified_time

        # Sin fecha de última modificación: no podemos verificar, riesgo alto
        if last_modified is None:
            return Finding(
                finding_type=FindingType.UNROTATED_ACCOUNT,
                risk_level=RiskLevel.HIGH,
                safe_name=account.safe_name,
                account_name=account.account_name,
                detail=(
                    f"La cuenta '{account.account_name}' del safe "
                    f"'{account.safe_name}' no expone lastModifiedTime; "
                    f"no es posible verificar la rotación."
                ),
            )

        ahora = datetime.now(timezone.utc).timestamp()
        transcurridos = ahora - float(last_modified)
        umbral_segundos = rotation_days * 86400

        if transcurridos > umbral_segundos:
            dias = int(transcurridos // 86400)
            return Finding(
                finding_type=FindingType.UNROTATED_ACCOUNT,
                risk_level=RiskLevel.MEDIUM,
                safe_name=account.safe_name,
                account_name=account.account_name,
                detail=(
                    f"La cuenta '{account.account_name}' del safe "
                    f"'{account.safe_name}' lleva {dias} días sin rotar "
                    f"(umbral configurado: {rotation_days} días)."
                ),
            )

        return None


class ExcessivePermissionsAnalyzer:
    """Detecta combinaciones de permisos peligrosas sobre safes de producción."""

    DANGEROUS_COMBOS: Tuple[Tuple[str, ...], ...] = (
        ("ManageSafeMembers", "Delete"),
        ("UseAccounts", "RetrieveAccounts", "ManageSafe"),
        ("InitiateCPMAccountManagementOperations", "BackupSafe"),
    )

    @staticmethod
    def check(
        safe: SafeInfo, member: SafeMember, prod_pattern: str
    ) -> Optional[Finding]:
        # Solo evaluamos safes que coincidan con el patrón de producción
        if not re.search(prod_pattern, safe.safe_name):
            return None

        for combo in ExcessivePermissionsAnalyzer.DANGEROUS_COMBOS:
            if all(member.permissions.get(perm, False) for perm in combo):
                detalle = (
                    f"El miembro '{member.member_name}' ({member.member_type}) "
                    f"del safe de producción '{safe.safe_name}' acumula la "
                    f"combinación peligrosa de permisos: {', '.join(combo)}."
                )
                return Finding(
                    finding_type=FindingType.EXCESSIVE_PERMISSIONS,
                    risk_level=RiskLevel.HIGH,
                    safe_name=safe.safe_name,
                    member_name=member.member_name,
                    detail=detalle,
                )

        return None
