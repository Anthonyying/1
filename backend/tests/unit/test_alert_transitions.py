import pytest

from app.core.enums import AlertStatus, RoleName
from app.core.errors import AppError
from app.services.alerts import check_transition

# docs/api.md 的狀態轉換表
ALLOWED = {
    ("open", "investigating"),
    ("open", "resolved"),
    ("investigating", "open"),
    ("investigating", "resolved"),
    ("resolved", "investigating"),
    ("resolved", "closed"),
    ("closed", "investigating"),
}


@pytest.mark.parametrize("current", AlertStatus)
@pytest.mark.parametrize("target", AlertStatus)
def test_admin_transitions_match_the_documented_table(current, target):
    if (current, target) in ALLOWED:
        check_transition(current, target, RoleName.ADMIN, is_false_positive=False)
    else:
        with pytest.raises(AppError) as error:
            check_transition(current, target, RoleName.ADMIN, is_false_positive=False)
        assert (error.value.status_code, error.value.code) == (409, "invalid_transition")


def test_only_admin_can_reopen_a_closed_alert():
    with pytest.raises(AppError) as error:
        check_transition(
            AlertStatus.CLOSED, AlertStatus.INVESTIGATING, RoleName.USER, is_false_positive=False
        )
    assert error.value.status_code == 403


def test_false_positive_must_be_cleared_before_changing_status():
    with pytest.raises(AppError) as error:
        check_transition(
            AlertStatus.CLOSED, AlertStatus.INVESTIGATING, RoleName.ADMIN, is_false_positive=True
        )
    assert error.value.code == "invalid_transition"
