"""Runtime configuration for MoonMCP.

The standalone CLI applies local TOML settings before importing the application.
Only the administrator policy can supply authorizations.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    v = raw.strip().lower()
    if v in {"1", "true", "yes", "on", "y", "t", "enable", "enabled"}:
        return True
    if v in {"0", "false", "no", "off", "n", "f", "disable", "disabled"}:
        return False
    # An unrecognised OR EMPTY value must NOT silently disable a safety flag
    # (enforce_scope / block_private default True) — an empty string is what MCP
    # client env blocks and shell wrappers routinely produce for an "unset" var, so
    # treat it as "use the default", never as "off". Only explicit 0/false/off/…
    # disable.
    return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def split_entries(raw: str | None) -> list[str]:
    """Split a comma/space/newline-separated string into entries."""

    if not raw:
        return []
    return [e.strip() for e in raw.replace("\n", ",").replace(" ", ",").split(",") if e.strip()]


def _env_list(name: str) -> list[str]:
    raw = os.environ.get(name, "")
    return [item.strip() for item in raw.replace("\n", ",").split(",") if item.strip()]


def _default_state_dir() -> str:
    """Return the persistent state directory, creating it if needed.

    Priority: owner TOML via CLI → MOONMCP_STATE_DIR → ~/.hermes/moonmcp_state.
    Returns "" only if both home and env are unavailable. When a default is
    chosen, also sets MOONMCP_STATE_DIR in os.environ so downstream modules
    (MemoryStore.from_env, ProgramStore.from_env) pick it up automatically.
    """
    from .persistence import check_directory_path

    env = os.environ.get("MOONMCP_STATE_DIR", "").strip()
    if "MOONMCP_EXPECTED_LOCATION_ID" in os.environ:
        from .journal_check import check_location
        check_location(env)
        os.environ["MOONMCP_STATE_DIR"] = env
        return env
    if env:
        check_directory_path(env)
        os.makedirs(env, mode=0o700, exist_ok=True)
        return env
    home = os.path.expanduser("~")
    if home and home != "~":
        d = os.path.join(home, ".hermes", "moonmcp_state")
        try:
            check_directory_path(d)
            os.makedirs(d, mode=0o700, exist_ok=True)
            # Set env so MemoryStore.from_env / ProgramStore.from_env see it
            os.environ["MOONMCP_STATE_DIR"] = d
            return d
        except OSError:
            pass
    return ""


@dataclass(frozen=True)
class Settings:
    """Immutable snapshot of MoonMCP configuration."""

    # --- Scope / safety ---------------------------------------------------
    # The standalone server always enforces the owner scope. Explicit
    # settings constructed inside Python are for trusted embedding.
    enforce_scope: bool = True
    # Snapshot of the owner policy, never a list supplied by an MCP request.
    scope: list[str] = field(default_factory=list)
    # Out-of-scope entries that always override the allowlist.
    scope_exclude: list[str] = field(default_factory=list)
    # The client cannot raise either capability above the owner's ceiling.
    allow_intrusive: bool = False
    # Hard-block private / loopback / link-local / reserved IP targets (SSRF
    # guard). No active tool can bypass this. Turn OFF for internal-network
    # engagements where you deliberately test RFC1918 space.
    block_private: bool = True

    # --- Networking -------------------------------------------------------
    # Global default request timeout in seconds.
    timeout: float = 10.0
    # Environment-based launches keep the default bound for a legacy zero.
    # Direct Python fixtures can still supply their own Settings object.
    rate_limit: float = 10.0
    # Max concurrent outbound connections.
    max_concurrency: int = 20
    # User-Agent used for HTTP probing. Default is a generic browser UA so the
    # probe traffic does not fingerprint the tool (many WAFs — PT AF, QRATOR —
    # block non-browser UAs). Override via MOONMCP_USER_AGENT for a program UA.
    user_agent: str = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
    # Follow HTTP redirects when probing.
    follow_redirects: bool = True
    max_redirects: int = 5

    # --- OSINT / API keys (all optional) ----------------------------------
    shodan_api_key: str | None = None
    # Custom NVD API key raises the CVE-lookup rate limit.
    nvd_api_key: str | None = None

    # --- External CLI integration ----------------------------------------
    # Allow MoonMCP to shell out to installed CLI tools (nuclei, httpx, ...).
    allow_external_tools: bool = True
    # Hard ceiling (seconds) on any single external CLI invocation.
    external_timeout: float = 300.0

    # Directory for saved page screenshots (Playwright, optional).
    screenshot_dir: str = ""

    # Directory for persistent state (memory.db, programs.json, snapshots).
    # When None, all state is in-memory (lost on restart). When set, the
    # server creates it on startup and memory/programs/snapshots survive
    # restarts. Default: ~/.hermes/moonmcp_state (auto-created).
    state_dir: str = ""
    scope_policy: str = "embedded"


def load_settings() -> Settings:
    """Take a snapshot without accepting grants from the invoking client."""
    from .owner_config import configured

    with configured():
        return _load_settings()


def _load_settings() -> Settings:
    from .owner_config import policy_for
    from .owner_scope import OwnerScope

    state_dir = _default_state_dir()
    policy = policy_for(state_dir)
    # Legacy launcher values can detect a mismatch, never confer authority.
    if policy.status == "loaded":
        for key, rules in (("MOONMCP_SCOPE", policy.allow), ("MOONMCP_SCOPE_EXCLUDE", policy.deny)):
            if key in os.environ and set(_env_list(key)) != set(rules):
                policy = OwnerScope("legacy_conflict")
                break
    if not _env_bool("MOONMCP_ENFORCE_SCOPE", True) or not _env_bool("MOONMCP_BLOCK_PRIVATE", True):
        policy = OwnerScope("unsafe_settings")

    has_grants = bool(policy.allow)
    return Settings(
        enforce_scope=True,
        scope=list(policy.allow),
        scope_exclude=list(policy.deny),
        scope_policy=policy.status,
        allow_intrusive=has_grants and policy.allow_intrusive and _env_bool("MOONMCP_ALLOW_INTRUSIVE", False),
        block_private=True,
        timeout=_env_float("MOONMCP_TIMEOUT", 10.0),
        rate_limit=_env_float("MOONMCP_RATE_LIMIT", Settings.rate_limit) or Settings.rate_limit,
        max_concurrency=_env_int("MOONMCP_MAX_CONCURRENCY", 20),
        user_agent=os.environ.get(
            "MOONMCP_USER_AGENT",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        ),
        follow_redirects=_env_bool("MOONMCP_FOLLOW_REDIRECTS", True),
        max_redirects=_env_int("MOONMCP_MAX_REDIRECTS", 5),
        shodan_api_key=os.environ.get("MOONMCP_SHODAN_API_KEY") or os.environ.get("SHODAN_API_KEY"),
        nvd_api_key=os.environ.get("MOONMCP_NVD_API_KEY") or os.environ.get("NVD_API_KEY"),
        allow_external_tools=(has_grants and policy.allow_external_tools
                              and _env_bool("MOONMCP_ALLOW_EXTERNAL_TOOLS", False)),
        external_timeout=_env_float("MOONMCP_EXTERNAL_TIMEOUT", 300.0),
        screenshot_dir=os.environ.get("MOONMCP_SCREENSHOT_DIR", ""),
        state_dir=state_dir,
    )


def validate_config() -> dict:
    """Preflight settings without creating stores, resolving names or printing values."""
    import math
    from pathlib import Path

    from .catalog import PROFILES
    from .journal_check import check_location
    from .note_sources import note_pins
    from .persistence import JOURNAL_FILES, check_directory_path, check_journal_root
    from .registry import FAMILIES, POLICIES

    errors: list[str] = []
    warnings: list[str] = []
    env = os.environ
    for key in ("ENFORCE_SCOPE", "BLOCK_PRIVATE", "ALLOW_EXTERNAL_TOOLS", "ALLOW_INTRUSIVE",
                "FOLLOW_REDIRECTS", "AUDIT_FSYNC", "COMPACT", "USAGE"):
        field_name = "MOONMCP_" + key
        raw = env.get(field_name)
        if raw is None:
            continue
        if key == "USAGE":
            valid = raw in ("0", "1")
        elif key in ("COMPACT", "AUDIT_FSYNC"):
            valid = raw.strip().lower() in {"yes","no","true","false","0","1","on","off"}
        else:
            valid = _env_bool(field_name, True) == _env_bool(field_name, False)
        if not valid or (key in ("ENFORCE_SCOPE", "BLOCK_PRIVATE") and not _env_bool(field_name, True)):
            errors.append(field_name)
    for key in ("TIMEOUT", "RATE_LIMIT", "MAX_CONCURRENCY", "MAX_REDIRECTS", "EXTERNAL_TIMEOUT",
                "AUDIT_BACKUPS", "AUDIT_MAX_BYTES"):
        field_name = "MOONMCP_" + key
        if field_name not in env:
            continue
        try:
            number = (float if key in ("TIMEOUT", "RATE_LIMIT", "EXTERNAL_TIMEOUT") else int)(env[field_name])
            if key == "RATE_LIMIT" and number == 0:
                warnings.append("default_rate_limit_applied")
                continue
            lower = {"MAX_REDIRECTS":0, "AUDIT_BACKUPS":0, "AUDIT_MAX_BYTES":512}.get(key)
            if not math.isfinite(number) or (number <= 0 if lower is None else number < lower):
                raise ValueError
            if key == "AUDIT_BACKUPS" and number > 20:
                raise ValueError
        except (ValueError, OverflowError):
            errors.append(field_name)
    if env.get("MOONMCP_PROFILE","full").strip().lower() not in PROFILES:
        errors.append("MOONMCP_PROFILE")
    for option in ("MOONMCP_HIDE_TOOLS", "MOONMCP_EXPOSE_TOOLS"):
        if any(name not in POLICIES and name not in FAMILIES for name in env.get(option, "").replace(",", " ").split()):
            errors.append(option)
    if env.get("MOONMCP_JOURNAL_PEERS", "").strip():
        from .report_transport import peer_plans

        try:
            peer_plans(env["MOONMCP_JOURNAL_PEERS"].split())
        except ValueError:
            errors.append("MOONMCP_JOURNAL_PEERS")
    try:
        note_pins()
    except ValueError:
        errors.append("MOONMCP_NOTE_PINS")
    strict = env.get("MOONMCP_STRICT_STATE", "0")
    if strict not in ("0", "1") or (strict == "1" and os.name != "posix"):
        errors.append("MOONMCP_STRICT_STATE")
    root = env.get("MOONMCP_STATE_DIR","").strip()
    if not root and "MOONMCP_EXPECTED_LOCATION_ID" not in env and env.get("MOONMCP_USAGE") != "1":
        warnings.append("implicit_state_directory")
        root = os.path.expanduser("~/.hermes/moonmcp_state")
    if not root or (strict == "1" and "implicit_state_directory" in warnings):
        errors.append("MOONMCP_STATE_DIR")
    else:
        try:
            if not os.path.isabs(root):
                raise ValueError
            check_location(root)
            check_directory_path(root)
            if Path(root).exists() or Path(root).is_symlink():
                check_journal_root(root)
                if Path(root).stat().st_mode & 0o077:
                    warnings.append("journal_directory_permissions")
                if any(p.exists() and p.stat().st_mode & 0o077 for p in
                       (Path(root)/name for name in JOURNAL_FILES)):
                    warnings.append("journal_file_permissions")
            else:
                warnings.append("new_journal")
        except (ValueError, OSError):
            errors.append("MOONMCP_STATE_DIR")
    for key, default in [("ENFORCE_SCOPE",True),("BLOCK_PRIVATE",True),("ALLOW_INTRUSIVE",False)]:
        if _env_bool("MOONMCP_"+key,default) != default:
            warnings.append("MOONMCP_"+key)
    return {"ok": not errors, "invalid": sorted(errors), "warnings": sorted(warnings)}
