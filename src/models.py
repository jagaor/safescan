from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, ConfigDict


class SafeInfo(BaseModel):
    """Metadatos de un safe de CyberArk."""
    model_config = ConfigDict(extra="ignore")

    safe_name: str = Field(..., description="Nombre único del safe")
    description: str = Field(default="", description="Descripción del safe")
    managing_cpm: str = Field(default="", description="CPM que gestiona el safe")
    number_of_versions_retention: int = Field(
        default=0, description="Número de versiones retenidas"
    )


class SafeMember(BaseModel):
    """Miembro de un safe con sus permisos efectivos."""
    model_config = ConfigDict(extra="ignore")

    member_name: str = Field(..., description="Nombre del miembro")
    member_type: str = Field(..., description="Tipo de miembro (User, Group, Role...)")
    permissions: dict[str, bool] = Field(
        default_factory=dict, description="Mapa de permiso -> concedido"
    )


class AccountInfo(BaseModel):
    """Cuenta almacenada en un safe."""
    model_config = ConfigDict(extra="ignore")

    account_id: str = Field(..., description="Identificador de la cuenta")
    name: str = Field(..., description="Nombre de la cuenta")
    address: str = Field(default="", description="Dirección del recurso")
    username: str = Field(default="", description="Usuario de la cuenta")
    platform_id: str = Field(default="", description="Plataforma asociada")
    safe_name: str = Field(..., description="Safe que contiene la cuenta")
    secret_management: dict = Field(
        default_factory=dict,
        description="Gestión del secreto; puede incluir last_modified_time (unix)",
    )

    @property
    def last_modified_time(self) -> Optional[int]:
        """Devuelve el timestamp unix de última modificación, si existe."""
        value = self.secret_management.get("last_modified_time")
        if isinstance(value, int):
            return value
        return None


class FindingType(str, Enum):
    """Tipos de hallazgo detectables por SafeScan."""
    ORPHAN_SAFE = "ORPHAN_SAFE"
    UNROTATED_ACCOUNT = "UNROTATED_ACCOUNT"
    EXCESSIVE_PERMISSIONS = "EXCESSIVE_PERMISSIONS"


class RiskLevel(str, Enum):
    """Nivel de riesgo asociado a un hallazgo o al informe global."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class Finding:
    """Hallazgo individual emitido por un detector."""
    finding_type: FindingType
    safe_name: str
    subject: str
    detail: str
    risk_level: RiskLevel


@dataclass
class AuditReport:
    """Informe agregado de una auditoría completa."""
    timestamp: str
    safes_total: int
    accounts_total: int
    members_total: int
    findings: list[Finding] = field(default_factory=list)
    global_risk: RiskLevel = RiskLevel.LOW
