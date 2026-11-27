"""CaseVault settings. Secure by default: anything weaker is opt-in via env."""
import os
from pathlib import Path

from dotenv import load_dotenv

from .envutil import (env_bool, env_int, env_list, get_secret, parse_cidrs, parse_fernet_keys,
                      validate_secret_key)

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

# --- Secrets / core -------------------------------------------------------
DEBUG = env_bool("DJANGO_DEBUG", False)  # default OFF: no stack traces to users
# Placeholders and short keys are rejected at startup (fail closed). Docker secrets work via *_FILE.
SECRET_KEY = validate_secret_key(get_secret("DJANGO_SECRET_KEY"))
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")
# The Django admin bypasses application authorisation and auditing. It is OFF unless explicitly enabled,
# and defaults to on only in DEBUG (local development).
ENABLE_DJANGO_ADMIN = env_bool("DJANGO_ENABLE_ADMIN", DEBUG)

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "cases",
    "audit",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "config.middleware.SecurityHeadersMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]

# --- Database -------------------------------------------------------------
if os.environ.get("POSTGRES_DB"):
    DATABASES = {"default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ["POSTGRES_DB"],
        "USER": os.environ.get("POSTGRES_USER", ""),
        "PASSWORD": get_secret("POSTGRES_PASSWORD", ""),
        "HOST": os.environ.get("POSTGRES_HOST", "localhost"),
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
    }}
else:
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --- Authentication -------------------------------------------------------
AUTH_USER_MODEL = "accounts.User"
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",  # primary: Argon2id
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",  # only to verify legacy hashes
]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
# Login abuse controls (see docs/decisions/0002-login-throttling.md)
LOGIN_THROTTLE = {
    "WINDOW_SECONDS": 15 * 60,
    "MAX_PER_IP_AND_USERNAME": 5,   # slows password guessing against one account from one place
    "MAX_PER_IP": 20,               # slows enumeration / spraying from one place
    "MAX_PER_USERNAME": 30,         # slows distributed guessing against one account
}
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "case-list"
LOGOUT_REDIRECT_URL = "login"

# --- Sessions / cookies ---------------------------------------------------
SESSION_COOKIE_AGE = 30 * 60          # 30 min idle timeout...
SESSION_SAVE_EVERY_REQUEST = True     # ...refreshed on activity
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_HTTPONLY = True

# --- Transport / headers --------------------------------------------------
SECURE_SSL_REDIRECT = env_bool("DJANGO_SSL_REDIRECT", not DEBUG)
SECURE_REDIRECT_EXEMPT = [r"^healthz/$"]  # container health probe (not exposed through the edge proxy)
# Production: one year. The local demo stack sets a short value so a browser does not pin "localhost" to HTTPS.
SECURE_HSTS_SECONDS = 0 if DEBUG else env_int("DJANGO_HSTS_SECONDS", 31536000)
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

# --- Reverse proxy (docs/decisions/0006-deployment.md) --------------------
# Only believe X-Forwarded-Proto / X-Real-IP when the app sits behind OUR proxy. Anyone can send these headers.
BEHIND_PROXY = env_bool("DJANGO_BEHIND_PROXY", False)
if BEHIND_PROXY:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
TRUSTED_PROXY_CIDRS = parse_cidrs(env_list("DJANGO_TRUSTED_PROXY_CIDRS"))

# --- Evidence storage (docs/decisions/0004-evidence-handling.md) --------------
# Outside static/templates and never served by the web server.
EVIDENCE_ROOT = Path(os.environ.get("EVIDENCE_ROOT", BASE_DIR / "evidence_store"))
EVIDENCE_MAX_BYTES = 10 * 1024 * 1024
EVIDENCE_MAX_FILES_PER_CASE = 25
# Comma-separated Fernet keys. The FIRST encrypts; ALL can decrypt (rotation: prepend a new key).
# Validated at startup so a malformed key fails immediately, not on the first upload.
EVIDENCE_ENCRYPTION_KEYS = parse_fernet_keys((get_secret("EVIDENCE_ENCRYPTION_KEYS") or "").split(","))
UPLOAD_RATE = {"MAX_ATTEMPTS": 30, "WINDOW_SECONDS": 3600}  # per user, successful + rejected
FILE_UPLOAD_PERMISSIONS = 0o600
FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o700
REPORT_MAX_PER_CASE = 20
LISTING_PAGE_SIZE = 20
AUDIT_PAGE_SIZE = 50

# --- Misc -----------------------------------------------------------------
LANGUAGE_CODE = "en-gb"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True
STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": "INFO"},
}
