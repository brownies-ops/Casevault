"""Text sanitisation for client-facing reports. Just Python, no Django imports."""
import re
import unicodedata

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_KEY_VALUE = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)(\S+)")


def sanitise_text(text, max_len=5000):
    """
    Strip control characters and redact obvious credentials.
    Redaction is heuristic, it catches common patterns (key=value pairs, PEM private
    keys, AWS access key ids) and will miss credentials written in prose.
    """
    text = unicodedata.normalize("NFC", text or "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL.sub("", text)
    text = _PEM.sub("[REDACTED PRIVATE KEY]", text)
    text = _AWS_KEY.sub("[REDACTED ACCESS KEY]", text)
    text = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    return text[:max_len]
