"""Test-only overrides. Never used outside pytest."""
import os

os.environ.setdefault("DJANGO_SECRET_KEY", "test-only-key-" + "x" * 40)  # must pass the real length check
os.environ.setdefault("DJANGO_DEBUG", "false")

from cryptography.fernet import Fernet  # noqa: E402

os.environ.setdefault("EVIDENCE_ENCRYPTION_KEYS", Fernet.generate_key().decode())

from .settings import *  # noqa: E402,F401,F403

SECURE_SSL_REDIRECT = False  # Django test client speaks plain HTTP
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]  # speed only
ENABLE_DJANGO_ADMIN = True  # some tests exercise the admin; production default is OFF (see test_deployment_config)
