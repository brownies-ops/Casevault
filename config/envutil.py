"""
Configuration helpers. Importable without Django settings, so they are unit-testable.
The application REFUSES TO START on unsafe configuration (fail closed) rather than limping on.
"""
import ipaddress
import os
from pathlib import Path

PLACEHOLDERS = {"", "change-me", "changeme", "replace-me", "your-secret-key", "secret", "password"}
MIN_SECRET_KEY_LENGTH = 32


class ConfigError(RuntimeError):
    """Unsafe or missing configuration. Messages never include secret values."""


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def env_int(name, default):
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer.")


def env_list(name, default=""):
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


def get_secret(name, default=None):
    """
    Read a secret. NAME_FILE (a path such as /run/secrets/NAME, as mounted by Docker secrets) wins over
    NAME itself. File-based secrets do not appear in `docker inspect` or in the process environment.
    """
    file_var = os.environ.get(f"{name}_FILE")
    if file_var:
        try:
            return Path(file_var).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"{name}_FILE is set but the file {file_var!r} cannot be read.") from exc
    value = os.environ.get(name)
    return value.strip() if value is not None else default


def validate_secret_key(value):
    if value is None or value.strip().lower() in PLACEHOLDERS:
        raise ConfigError(
            "DJANGO_SECRET_KEY is missing or still a placeholder. Generate one with: "
            'python -c "import secrets; print(secrets.token_urlsafe(50))"'
        )
    if len(value) < MIN_SECRET_KEY_LENGTH:
        raise ConfigError(f"DJANGO_SECRET_KEY is too short (minimum {MIN_SECRET_KEY_LENGTH} characters).")
    return value


def parse_fernet_keys(raw_keys):
    """Validate evidence-encryption keys at startup, so a bad key fails now and not on the first upload."""
    from cryptography.fernet import Fernet

    keys = [k.strip() for k in raw_keys if k and k.strip()]
    if not keys:
        raise ConfigError(
            "EVIDENCE_ENCRYPTION_KEYS is not set. Generate one with: "
            'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
        )
    for position, key in enumerate(keys, 1):
        try:
            Fernet(key)
        except (ValueError, TypeError):
            raise ConfigError(f"EVIDENCE_ENCRYPTION_KEYS entry {position} is not a valid Fernet key.")
    return keys


def parse_cidrs(values):
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ConfigError(f"Invalid network in the trusted proxy list: {value!r}")
    return networks
