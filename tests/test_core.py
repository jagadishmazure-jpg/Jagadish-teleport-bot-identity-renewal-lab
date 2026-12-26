import pytest

from bot_identity.core import (
    MAX_TTL_SECONDS, BotRegistry, run_demo, run_evaluation,
)


def make():
    reg = BotRegistry()
    bot = reg.enroll("deploy-bot", ["deploy-staging", "read-logs"],
                     ttl_seconds=7200, now=1000)
    return reg, bot


def test_enrolled_bot_token_verifies():
    reg, bot = make()
    assert reg.verify_token("deploy-bot", bot.token, now=2000) == (True, "allowed")


def test_renewal_before_expiry_extends():
    reg, bot = make()
    reg.renew("deploy-bot", ttl_seconds=7200, now=6000)
    assert bot.expires_at == 13200 and bot.version == 2


def test_renewal_rotates_old_token_out():
    reg, bot = make()
    old_token = bot.token
    reg.renew("deploy-bot", ttl_seconds=7200, now=6000)
    assert reg.verify_token("deploy-bot", old_token, now=6100)[1] == "token_mismatch"
    assert reg.verify_token("deploy-bot", bot.token, now=6100)[0]


def test_needs_renewal_inside_window_only():
    reg, bot = make()
    assert reg.needs_renewal("deploy-bot", now=2000) is False
    assert reg.needs_renewal("deploy-bot", now=6000) is True
    assert reg.needs_renewal("deploy-bot", now=9999) is False


def test_revoked_bot_renewal_denied():
    reg, bot = make()
    assert reg.revoke("deploy-bot") is True
    with pytest.raises(PermissionError):
        reg.renew("deploy-bot", ttl_seconds=3600, now=2000)


def test_revoked_bot_token_denied():
    reg, bot = make()
    reg.revoke("deploy-bot")
    assert reg.verify_token("deploy-bot", bot.token, now=2000) == (False, "revoked_bot")


def test_expired_bot_cannot_renew():
    reg, bot = make()
    with pytest.raises(PermissionError):
        reg.renew("deploy-bot", ttl_seconds=3600, now=8200)
    with pytest.raises(PermissionError):
        reg.renew("deploy-bot", ttl_seconds=3600, now=9999)


def test_expired_bot_token_denied():
    reg, bot = make()
    assert reg.verify_token("deploy-bot", bot.token, now=9999) == (False, "expired_bot")


def test_absent_bot_renewal_denied():
    reg, _ = make()
    with pytest.raises(PermissionError):
        reg.renew("ghost-bot", ttl_seconds=3600, now=2000)
    assert reg.verify_token("ghost-bot", "whatever", now=2000) == (False, "absent_bot")


def test_role_escalation_on_renewal_denied_bypass():
    reg, bot = make()
    with pytest.raises(PermissionError):
        reg.renew("deploy-bot", 3600, now=2000,
                  requested_roles=["deploy-staging", "prod-admin"])
    assert "prod-admin" not in bot.roles


def test_role_narrowing_on_renewal_allowed():
    reg, bot = make()
    reg.renew("deploy-bot", 3600, now=2000, requested_roles=["read-logs"])
    assert bot.roles == ("read-logs",)


def test_empty_requested_roles_rejected():
    reg, _ = make()
    with pytest.raises(ValueError):
        reg.renew("deploy-bot", 3600, now=2000, requested_roles=[])


def test_ttl_over_cap_rejected_enroll_and_renew():
    reg = BotRegistry()
    with pytest.raises(ValueError):
        reg.enroll("bot", ["read"], MAX_TTL_SECONDS + 1, now=0)
    reg2, _ = make()
    with pytest.raises(ValueError):
        reg2.renew("deploy-bot", MAX_TTL_SECONDS + 1, now=2000)


def test_empty_name_and_roles_rejected():
    reg = BotRegistry()
    with pytest.raises(ValueError):
        reg.enroll("", ["read"], 3600, now=0)
    with pytest.raises(ValueError):
        reg.enroll("bot", [], 3600, now=0)
    with pytest.raises(ValueError):
        reg.enroll("bot", None, 3600, now=0)


def test_duplicate_active_enrolment_refused():
    reg, _ = make()
    with pytest.raises(ValueError):
        reg.enroll("deploy-bot", ["read-logs"], 3600, now=2000)


def test_reenrol_after_expiry_allowed():
    reg, bot = make()
    fresh = reg.enroll("deploy-bot", ["read-logs"], 3600, now=9000)
    assert fresh.version == 1 and fresh.expires_at == 12600
    assert reg.verify_token("deploy-bot", fresh.token, now=9100)[0]


def test_revoke_unknown_or_twice_returns_false():
    reg, _ = make()
    assert reg.revoke("ghost-bot") is False
    assert reg.revoke("deploy-bot") is True
    assert reg.revoke("deploy-bot") is False


def test_wrong_and_absent_token_denied():
    reg, bot = make()
    assert reg.verify_token("deploy-bot", "bot-token-forged", now=2000)[1] == (
        "token_mismatch")
    assert reg.verify_token("deploy-bot", None, now=2000)[0] is False
    assert reg.verify_token("deploy-bot", "", now=2000)[0] is False


def test_time_to_expiry_and_unknown_bot():
    reg, bot = make()
    assert reg.time_to_expiry("deploy-bot", now=1000) == 7200
    assert reg.time_to_expiry("deploy-bot", now=9999) == 0
    with pytest.raises(KeyError):
        reg.time_to_expiry("ghost-bot", now=1000)
    with pytest.raises(KeyError):
        reg.needs_renewal("ghost-bot", now=1000)


def test_demo_and_evaluation_gate_pass():
    demo = run_demo()
    assert demo["old_token_after_renewal"] == "token_mismatch"
    assert demo["new_token_after_renewal"] == "allowed"
    assert all(ok for _, ok in run_evaluation())
