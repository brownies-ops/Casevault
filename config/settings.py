"""CaseVault settings. Secure by default: anything weaker is opt-in via env."""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


# --- Secrets / core -------------------------------------------------------
DEBUG = env_bool("DJANGO_DEBUG", False)  # default OFF: no stack traces to users
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY")
if not SECRET_KEY:
    # Fail closed: never fall back to a hard-coded key.
    raise RuntimeError("DJANGO_SECRET_KEY is not set. Copy .env.example to .env.")
ALLOWED_HOSTS = [h.strip() for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]

INSTALLED_APPS = [
    "django.contrib.admin",  # dev convenience; restrict or remove in production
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
        "PASSWORD": os.environ.get("POSTGRES_PASSWORD", ""),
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

# --- Transport / headers --------------------------------------------------
SECURE_SSL_REDIRECT = env_bool("DJANGO_SSL_REDIRECT", not DEBUG)
SECURE_HSTS_SECONDS = 0 if DEBUG else 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
# If Nginx terminates TLS, also set SECURE_PROXY_SSL_HEADER (done at deploy stage).

# --- Evidence storage (docs/decisions/0004-evidence-handling.md) --------------
# Outside static/templates and never served by the web server.
EVIDENCE_ROOT = Path(os.environ.get("EVIDENCE_ROOT", BASE_DIR / "evidence_store"))
EVIDENCE_MAX_BYTES = 10 * 1024 * 1024
EVIDENCE_MAX_FILES_PER_CASE = 25
# Comma-separated Fernet keys. The FIRST encrypts; ALL can decrypt (rotation: prepend a new key).
EVIDENCE_ENCRYPTION_KEYS = [k.strip() for k in os.environ.get("EVIDENCE_ENCRYPTION_KEYS", "").split(",") if k.strip()]
if not EVIDENCE_ENCRYPTION_KEYS:
    raise RuntimeError("EVIDENCE_ENCRYPTION_KEYS is not set. See .env.example for how to generate one.")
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
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "INFO"},
}
