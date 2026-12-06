"""
Local-only authentication for the engine.

The C# host and this engine share a random secret stored in a per-user file
(default: %LOCALAPPDATA%\\NetShield\\engine.token). Whichever side starts first
creates it; the other reads it. Nothing is hardcoded in source or in
appsettings.json any more, so a copy of the repository does not contain a
usable credential.

Override the location with NETSHIELD_TOKEN_FILE, or supply the secret
directly with NETSHIELD_ENGINE_TOKEN (useful for tests/CI).
"""
import hmac
import os
import secrets
import time
from pathlib import Path

_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


def token_file_path() -> Path:
    override = os.environ.get("NETSHIELD_TOKEN_FILE")
    if override:
        return Path(override)
    local_app_data = os.environ.get("LOCALAPPDATA")
    base = Path(local_app_data) / "NetShield" if local_app_data else Path.home() / ".netshield"
    return base / "engine.token"


def load_or_create_token() -> str:
    env_token = os.environ.get("NETSHIELD_ENGINE_TOKEN")
    if env_token:
        return env_token

    path = token_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    for _ in range(30):
        try:
            existing = path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        except FileNotFoundError:
            pass

        try:
            # O_EXCL: exactly one side (C# or Python) wins the creation race.
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            time.sleep(0.1)  # the other side is mid-write; re-read shortly
            continue

        token = secrets.token_urlsafe(32)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token)
        return token

    raise RuntimeError(f"Could not read or create the engine token file at {path}")


def tokens_match(supplied: str | None, expected: str) -> bool:
    if not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


def host_header_allowed(host_header: str | None) -> bool:
    """Blocks DNS-rebinding style requests: the engine only answers to its
    own loopback names, whatever a web page in the user's browser tries."""
    if not host_header:
        return False
    host = host_header.strip().lower()
    if host.startswith("["):
        end = host.find("]")
        host = host[: end + 1] if end != -1 else host
    else:
        host = host.split(":", 1)[0]
    return host in _ALLOWED_HOSTS
