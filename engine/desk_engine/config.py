"""Engine settings, read once from the environment.

Two modes share one code base:

* ``desktop`` — started by the desktop app as a local sidecar. Binds to 127.0.0.1 only, one local
  user, authenticated with a per-launch token the desktop app passes in ``DESK_LOCAL_TOKEN``.
* ``server`` — the Team Server. Accounts, invitations, roles, webhooks for WhatsApp and Telegram.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ConfigError

VERSION = "1.6.0"


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name, default)
    value = value.strip()
    # A value that is only an inline comment is treated as empty.
    return "" if value.startswith("#") else value


def _bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if not raw:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


IDLE_MIN, IDLE_MAX = 30, 45   # the inactivity window an operator may choose on a Team Server, in minutes


def _idle_minutes(value: int, mode: str) -> int:
    """The inactivity window is a security setting with a bounded range: an operator may lengthen it to 45 minutes
    for a team that needs it, never beyond, and may not shorten it below 30 or switch it off on a server."""
    if mode == "desktop":
        return value
    if value < IDLE_MIN or value > IDLE_MAX:
        clamped = max(IDLE_MIN, min(IDLE_MAX, value)) if value else IDLE_MIN
        logging.getLogger("desk").warning("DESK_SESSION_IDLE_MINUTES=%s is outside %s-%s; using %s", value, IDLE_MIN, IDLE_MAX, clamped)
        return clamped
    return value


def _hours(name: str, default: int, mode: str, lo: int, hi: int) -> int:
    """An absolute session lifetime in hours, bounded on a Team Server. ``DESK_SESSION_DAYS`` from earlier releases
    is still read (days × 24) so an existing install keeps working, with a warning to move to hours."""
    raw = _env(name, "")
    if not raw and name == "DESK_SESSION_HOURS" and _env("DESK_SESSION_DAYS", ""):
        days = _minutes_or_days("DESK_SESSION_DAYS", "0")
        logging.getLogger("desk").warning("DESK_SESSION_DAYS is replaced by DESK_SESSION_HOURS; using %s hours", days * 24 if days else default)
        raw = str(days * 24) if days else ""
    if raw and not raw.isdigit():
        raise ConfigError(f"{name} must be a whole number of hours, not {raw!r}.")
    value = int(raw) if raw else default
    if mode == "desktop":
        return value
    if value < lo or value > hi:
        clamped = max(lo, min(hi, value)) if value else default
        logging.getLogger("desk").warning("%s=%s is outside %s-%s; using %s", name, value, lo, hi, clamped)
        return clamped
    return value


def _minutes_or_days(name: str, default: str) -> int:
    """A session limit: whole and never negative. These two knobs gate signing in, so a typo must stop
    the engine with a readable reason rather than lock everybody out or quietly remove the limit."""
    raw = _env(name, default)
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number of minutes or days, not {raw!r}.") from None
    if value < 0:
        raise ConfigError(f"{name} cannot be negative; use 0 to turn the limit off.")
    return value


def _bounded(name: str, default: int, lo: int, hi: int) -> int:
    """A whole number an operator may set within a range. One that is not a number stops the engine with a readable
    reason; one outside the range is brought to the nearer end of it, with a warning."""
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, not {raw!r}.") from None
    if value < lo or value > hi:
        clamped = max(lo, min(hi, value))
        logging.getLogger("desk").warning("%s=%s is outside %s-%s; using %s", name, value, lo, hi, clamped)
        return clamped
    return value


def _retry_after(name: str, default: tuple[int, int], lo: int, hi: int) -> tuple[int, int]:
    """The seconds from a failure to the second try and to the third: two whole numbers, e.g. ``300,1800``."""
    raw = _env(name)
    if not raw:
        return default
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != len(default) or not all(p.isdigit() for p in parts):
        raise ConfigError(f"{name} must be two whole numbers of seconds with a comma between them, such as "
                          f"{default[0]},{default[1]}, not {raw!r}.")
    waits = [int(p) for p in parts]
    clamped = [max(lo, min(hi, w)) for w in waits]
    if clamped != waits:
        logging.getLogger("desk").warning("%s=%s is outside %s-%s; using %s,%s", name, raw, lo, hi, *clamped)
    return clamped[0], clamped[1]


def _trusted_publishers(name: str) -> dict[str, str]:
    """Trusted agent-file publishers and their Ed25519 public keys (base64 or PEM), as JSON or ``Name=key`` pairs."""
    raw = _env(name)
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise ConfigError(f"{name} must be valid JSON or comma-separated Publisher=key pairs.") from exc
        if not isinstance(parsed, dict) or not all(isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
                                                   for k, v in parsed.items()):
            raise ConfigError(f"{name} JSON must map non-empty publisher names to public key strings.")
        return {k.strip(): v.strip() for k, v in parsed.items()}
    out: dict[str, str] = {}
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ConfigError(f"{name} entries must be Publisher=public_key, not {item!r}.")
        pub, key = item.split("=", 1)
        if not pub.strip() or not key.strip():
            raise ConfigError(f"{name} entries must have a non-empty publisher name and public key.")
        out[pub.strip()] = key.strip()
    return out


# The range an operator may set each bound of the Agent Studio in (docs/agent-studio/14-deployment.md).
STUDIO_TESTS_AT_ONCE = (1, 32)
STUDIO_TESTS_KEPT = (1, 200)
STUDIO_RUN_SECONDS = (300, 7 * 24 * 3600)     # five minutes to a week
STUDIO_TEST_SECONDS = (60, 24 * 3600)         # a minute to a day
STUDIO_RETRY_AFTER = (10, 24 * 3600)          # each wait: ten seconds to a day
STUDIO_TEAM_STEPS_AT_ONCE = (1, 12)           # 12 is the most steps a plan holds (studio/config.MAX_TEAM_STEPS)


@dataclass(frozen=True)
class Settings:
    mode: str
    data_dir: Path
    host: str
    port: int
    public_url: str
    site_url: str
    master_key: bytes
    local_token: str
    open_signup: bool
    allow_stdio_mcp: bool
    allow_private_network_urls: bool
    ui_dir: Path | None
    session_hours: int = 12         # absolute lifetime of an interactive session (Team Server: 1 to 24)
    admin_session_hours: int = 8    # … for a person who is admin or owner anywhere (Team Server: 1 to session_hours)
    reauth_minutes: int = 10        # how recently a person must have proved who they are for a high-risk action
    session_idle_minutes: int = 30  # sign out after this long with no activity (Team Server: 30 to 45; 0 = never)
    max_upload_mb: int = 25
    knowledge_cache_mb: int = 512    # memory for cached embedding matrices across all workspaces (0 = no limit)
    whatsapp_graph_version: str = "v26.0"
    log_level: str = "info"
    extra: dict[str, str] = field(default_factory=dict)
    storage: dict[str, Any] = field(default_factory=lambda: {"kind": "local", "encrypt": True})
    sealed: bool = False                     # DESK_SEALED: no connection outside the private network (egress.py)
    # DESK_AGENTS_STOPPED: the operator's stop. No agent of any workspace runs while it is set, and no screen and
    # no route lifts it (studio/governance.py).
    agents_stopped: bool = False
    egress_allow: tuple[str, ...] = ()       # DESK_EGRESS_ALLOW: hosts a sealed server may still reach
    # The Agent Studio's bounds. The defaults are the values it was built and tested with. The pages say the values
    # that are set.
    studio_tests_at_once: int = 4            # DESK_STUDIO_TESTS_AT_ONCE: tests under way on a Desk at the same moment
    studio_tests_kept: int = 20              # DESK_STUDIO_TESTS_KEPT: the newest tests kept for an agent
    studio_run_seconds: int = 24 * 3600      # DESK_STUDIO_RUN_SECONDS: a real run still open this long is ended
    studio_test_seconds: int = 3600          # DESK_STUDIO_TEST_SECONDS: and a test
    # DESK_STUDIO_RETRY_AFTER: seconds from a failure to the second try, and to the third. One fewer than the tries
    # (studio/schedule.MAX_ATTEMPTS).
    studio_retry_after: tuple[int, int] = (300, 1800)
    studio_team_steps_at_once: int = 3       # DESK_STUDIO_TEAM_STEPS_AT_ONCE: steps of one team's run under way at once
    # DESK_TRUSTED_PROXIES: the proxies whose X-Forwarded-For names the client. Never "anyone": a header a client
    # writes itself would then decide the address every per-address limit counts and the audit log records.
    trusted_proxies: str = "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7"
    studio_trusted_publishers: dict[str, str] = field(default_factory=dict)

    @property
    def is_desktop(self) -> bool:
        return self.mode == "desktop"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "desk.sqlite3"

    @property
    def files_dir(self) -> Path:
        return self.data_dir / "files"

    @property
    def oauth_redirect_uri(self) -> str:
        return f"{self.public_url.rstrip('/')}/oauth/callback"


def _decode_key(raw: str) -> bytes:
