"""Pure upload rules: no Django imports, so they can be unit-tested in isolation."""
import json
import os
import unicodedata

# Allowlist (never a denylist). Archives are excluded on purpose (zip bombs, nested content).
ALLOWED_TYPES = {
    ".txt": "text/plain",
    ".log": "text/plain",
    ".csv": "text/csv",
    ".json": "application/json",
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}
SIGNATURES = {
    ".pdf": (b"%PDF-",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
}
TEXT_EXTENSIONS = {".txt", ".log", ".csv", ".json"}
MAX_NAME_LENGTH = 100


def clean_filename(raw):
    """Display-only name. NEVER used to build a storage path."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = unicodedata.normalize("NFKC", name)
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*')
    name = name.strip(" .")
    stem, ext = os.path.splitext(name)
    return stem[: MAX_NAME_LENGTH - len(ext)] + ext


def extension_of(name):
    return os.path.splitext(name)[1].lower()


def content_matches_extension(ext, data):
    """Magic-byte check for binary types; strict UTF-8 (and JSON syntax) for text types."""
    if ext in SIGNATURES:
        return any(data.startswith(sig) for sig in SIGNATURES[ext])
    if ext in TEXT_EXTENSIONS:
        if b"\x00" in data:
            return False
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return False
        if ext == ".json":
            try:
                json.loads(text)
            except (ValueError, RecursionError):
                return False
        return True
    return False
