"""Test-only overrides. Never used outside pytest."""
import os

os.environ.setdefault("DJANGO_SECRET_KEY", "test-only-not-a-secret")
os.environ.setdefault("DJANGO_DEBUG", "false")

from .settings import *  # noqa: E402,F401,F403

SECURE_SSL_REDIRECT = False  # Django test client speaks plain HTTP
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]  # speed only
