import pytest
from datetime import datetime, timedelta, timezone
from src.detectors import (
    OrphanSafeDetector,
    RotationStalenessChecker,
    ExcessivePermissionsAnalyzer,
)
from src.models import (
    SafeInfo,
    SafeMember,
    AccountInfo,
    FindingType,
    RiskLevel,
)


@pytest.fixture
def safe_base():
    return SafeInfo(
        safe_name="Test-Safe",
        description="Safe de prueba",
        members=[],
        accounts=[],
    )


@pytest.fixture
def member_owner():
    return SafeMember(
        member_name="owner_user",
        member_type="User",
        permissions={"ManageSafeMembers": True, "Delete": False},
    )


@pytest.fixture
def member_no_owner():
    return SafeMember(
        member_name="basic_user",
        member_type="User",
        permissions={"ManageSafeMembers": False, "Delete": False},
    )


class TestOrphanSafeDetector:
    def test_safe_with_owner_no_finding(self, safe_base, member_owner):
        safe_base.members = [member_owner]
        detector = OrphanSafeDetector()
        findings = detector.detect([safe_base])
        assert findings == []

    def test_safe_without_owner_returns_finding(self, safe_base, member_no_owner):
        safe_base.members = [member_no_owner]
        detector = OrphanSafeDetector()
        findings = detector.detect([safe_base])
        assert len(findings) == 1
        finding = findings[0]
        assert finding.finding_type == FindingType.ORPHAN_SAFE
        assert finding.risk_level == RiskLevel.HIGH
        assert finding.safe_name == safe_base.safe_name

    def test_empty_members_returns_finding(self, safe_base):
        safe_base.members = []
        detector = OrphanSafeDetector()
        findings = detector.detect([safe_base])
        assert len(findings) == 1
        assert findings[0].finding_type == FindingType.ORPHAN_SAFE


class TestRotationStalenessChecker:
    def test_recent_rotation_no_finding(self, safe_base):
        account = AccountInfo(
            account_id="acc1",
            safe_name=safe_base.safe_name,
            name="user1",
            platform_id="WinServerLocal",
            last_modified_time=datetime.now(timezone.utc) - timedelta(days=10),
        )
        safe_base.accounts = [account]
        checker = RotationStalenessChecker(threshold_days=90)
        findings = checker.check([safe_base])
        assert findings == []

    def test_stale_rotation_returns_finding(self, safe_base):
        account = AccountInfo(
            account_id="acc2",
            safe_name=safe_base.safe_name,
            name="user2",
            platform_id="WinServerLocal",
            last_modified_time=datetime.now(timezone.utc) - timedelta(days=100),
        )
        safe_base.accounts = [account]
        checker = RotationStalenessChecker(threshold_days=90)
        findings = checker.check([safe_base])
        assert len(findings) == 1
        finding = findings[0]
        assert finding.finding_type == FindingType.UNROTATED
        assert finding.risk_level == RiskLevel.MEDIUM
        assert finding.account_name == "user2"

    def test_null_last_modified_returns_high_finding(self, safe_base):
        account = AccountInfo(
            account_id="acc3",
            safe_name=safe_base.safe_name,
            name="user3",
            platform_id="WinServerLocal",
            last_modified_time=None,
        )
        safe_base.accounts = [account]
        checker = RotationStalenessChecker(threshold_days=90)
        findings = checker.check([safe_base])
        assert len(findings) == 1
        finding = findings[0]
        assert finding.finding_type == FindingType.UNROTATED
        assert finding.risk_level == RiskLevel.HIGH


class TestExcessivePermissionsAnalyzer:
    def test_non_prod_safe_no_finding(self, safe_base, member_owner):
        safe_base.safe_name = "Dev-Box"
        safe_base.members = [member_owner]
        analyzer = ExcessivePermissionsAnalyzer(prod_pattern="prod")
        findings = analyzer.analyze([safe_base])
        assert findings == []

    def test_prod_safe_dangerous_combo_returns_finding(self, safe_base):
        safe_base.safe_name = "Finance-Prod"
        dangerous_member = SafeMember(
            member_name="admin",
            member_type="User",
            permissions={"ManageSafeMembers": True, "Delete": True},
        )
        safe_base.members = [dangerous_member]
        analyzer = ExcessivePermissionsAnalyzer(prod_pattern="prod")
        findings = analyzer.analyze([safe_base])
        assert len(findings) == 1
        finding = findings[0]
        assert finding.finding_type == FindingType.EXCESSIVE_PERMISSIONS
        assert finding.risk_level == RiskLevel.HIGH

    def test_prod_safe_no_combo_no_finding(self, safe_base, member_owner):
        safe_base.safe_name = "Finance-Prod"
        safe_base.members = [member_owner]
        analyzer = ExcessivePermissionsAnalyzer(prod_pattern="prod")
        findings = analyzer.analyze([safe_base])
        assert findings == []
