"""Bot identity renewal simulation. By Aventure Cloud.

Fictional, offline, stdlib only. Bots renew before expiry or lose
access; renewal rotates the token and cannot widen roles.
"""
import hashlib
from dataclasses import dataclass

MAX_TTL_SECONDS = 24 * 3600
RENEWAL_WINDOW_SECONDS = 3600


@dataclass
class BotIdentity:
    name: str
    roles: tuple
    issued_at: int
    expires_at: int
    version: int = 1
    revoked: bool = False

    @property
    def token(self) -> str:
        raw = f"{self.name}|{self.version}|{self.expires_at}|simulation-only"
        return "bot-token-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class BotRegistry:
    def __init__(self, max_ttl=MAX_TTL_SECONDS,
                 renewal_window=RENEWAL_WINDOW_SECONDS):
        self.max_ttl = max_ttl
        self.renewal_window = renewal_window
        self._bots = {}

    def _validate_ttl(self, ttl_seconds):
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if ttl_seconds > self.max_ttl:
            raise ValueError("ttl_seconds exceeds the bot identity cap")

    def enroll(self, name, roles, ttl_seconds, now) -> BotIdentity:
        if not name or not str(name).strip():
            raise ValueError("bot name is required")
        clean_roles = tuple(r.strip() for r in (roles or []) if r and str(r).strip())
        if not clean_roles:
            raise ValueError("at least one role is required")
        self._validate_ttl(ttl_seconds)
        existing = self._bots.get(name)
        if existing is not None and not existing.revoked and now < existing.expires_at:
            raise ValueError("bot already enrolled and active")
        bot = BotIdentity(name=str(name).strip(), roles=clean_roles,
                          issued_at=now, expires_at=now + ttl_seconds)
        self._bots[bot.name] = bot
        return bot

    def get(self, name):
        return self._bots.get(name)

    def needs_renewal(self, name, now) -> bool:
        bot = self._bots.get(name)
        if bot is None:
            raise KeyError(f"unknown bot: {name!r}")
        if bot.revoked or now >= bot.expires_at:
            return False
        return (bot.expires_at - now) <= self.renewal_window

    def renew(self, name, ttl_seconds, now, requested_roles=None) -> BotIdentity:
        bot = self._bots.get(name)
        if bot is None:
            raise PermissionError("absent_bot: unknown bot cannot renew")
        if bot.revoked:
            raise PermissionError("revoked_bot: renewal denied")
        if now >= bot.expires_at:
            raise PermissionError("expired_bot: re-enrolment required")
        self._validate_ttl(ttl_seconds)
        if requested_roles is not None:
            wanted = tuple(r.strip() for r in requested_roles if r and str(r).strip())
            if not wanted:
                raise ValueError("requested_roles cannot be empty")
            if not set(wanted).issubset(set(bot.roles)):
                raise PermissionError("role_escalation_denied")
            bot.roles = wanted
        bot.version += 1
        bot.issued_at = now
        bot.expires_at = now + ttl_seconds
        return bot

    def revoke(self, name) -> bool:
        bot = self._bots.get(name)
        if bot is None or bot.revoked:
            return False
        bot.revoked = True
        return True

    def verify_token(self, name, token, now) -> tuple:
        bot = self._bots.get(name)
        if bot is None:
            return (False, "absent_bot")
        if bot.revoked:
            return (False, "revoked_bot")
        if now >= bot.expires_at:
            return (False, "expired_bot")
        if not token or token != bot.token:
            return (False, "token_mismatch")
        return (True, "allowed")

    def time_to_expiry(self, name, now) -> int:
        bot = self._bots.get(name)
        if bot is None:
            raise KeyError(f"unknown bot: {name!r}")
        return max(0, bot.expires_at - now)


def _sample():
    reg = BotRegistry()
    bot = reg.enroll("deploy-bot", ["deploy-staging"], ttl_seconds=7200, now=1000)
    return reg, bot


def run_demo() -> dict:
    reg, bot = _sample()
    old_token = bot.token
    needs = reg.needs_renewal("deploy-bot", now=6000)
    reg.renew("deploy-bot", ttl_seconds=7200, now=6000)
    return {
        "bot": bot.name,
        "needs_renewal_inside_window": needs,
        "old_token_after_renewal": reg.verify_token("deploy-bot", old_token, now=6100)[1],
        "new_token_after_renewal": reg.verify_token("deploy-bot", bot.token, now=6100)[1],
        "version_after_renewal": bot.version,
    }


def run_evaluation() -> list:
    reg, bot = _sample()
    old_token = bot.token
    reg.renew("deploy-bot", ttl_seconds=7200, now=6000)
    checks = [
        ("renewal before expiry succeeds", bot.version == 2),
        ("old token rotated out",
         not reg.verify_token("deploy-bot", old_token, now=6100)[0]),
        ("new token works", reg.verify_token("deploy-bot", bot.token, now=6100)[0]),
    ]
    try:
        reg.renew("deploy-bot", 3600, now=6100,
                  requested_roles=["deploy-staging", "prod-admin"])
        checks.append(("role escalation on renewal denied", False))
    except PermissionError:
        checks.append(("role escalation on renewal denied", True))
    reg.revoke("deploy-bot")
    try:
        reg.renew("deploy-bot", 3600, now=6200)
        checks.append(("revoked bot renewal denied", False))
    except PermissionError:
        checks.append(("revoked bot renewal denied", True))
    try:
        reg.renew("ghost-bot", 3600, now=6200)
        checks.append(("absent bot renewal denied", False))
    except PermissionError:
        checks.append(("absent bot renewal denied", True))
    return checks
