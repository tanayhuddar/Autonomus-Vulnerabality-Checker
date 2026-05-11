import re

from scanner import config

_sql_errors = re.compile(r"(sql syntax|mysql|sqlite|odbc|psql|postgres|maria|pdoexception|sqlstate|ora-\d+)", re.IGNORECASE)
_stack_errors = re.compile(r"(traceback|stack trace|exception|fatal error|warning:|unhandled)", re.IGNORECASE)
_aws_key = re.compile(r"AKIA[0-9A-Z]{16}")
_jwt = re.compile(r"eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}")


def clip(text):
    if not isinstance(text, str):
        return ""
    t = " ".join(text.split())
    if len(t) > int(config.EVIDENCE_MAX_LEN):
        return t[: int(config.EVIDENCE_MAX_LEN)]
    return t


def detect_errors(text):
    if not isinstance(text, str):
        return False
    if _sql_errors.search(text):
        return True
    if _stack_errors.search(text):
        return True
    return False


def detect_sensitive(text):
    if not isinstance(text, str):
        return []
    hits = []
    if _aws_key.search(text):
        hits.append("AWS key pattern")
    if _jwt.search(text):
        hits.append("JWT-like token")
    return hits


def score(signals):
    w = config.CONFIDENCE_WEIGHTS
    total = 0
    if signals.get("error"):
        total += int(w.get("Strong", 40))
    if signals.get("sensitive"):
        total += int(w.get("Strong", 40))
    if signals.get("reflection"):
        total += int(w.get("Medium", 30))
    if signals.get("length_diff"):
        total += int(w.get("Weak", 20))
    if signals.get("header_misconfig"):
        total += int(w.get("Weak", 20))

    if total > 100:
        total = 100

    if total >= 80:
        sev = "High"
    elif total >= 60:
        sev = "Medium"
    elif total > 0:
        sev = "Low"
    else:
        sev = "Low"

    return int(total), sev


def evidence_from(signals):
    if signals.get("sensitive"):
        return clip("Sensitive data leakage signal")
    if signals.get("error"):
        return clip("Server error signal detected")
    if signals.get("reflection"):
        return clip("Reflection signal detected")
    if signals.get("length_diff"):
        return clip("Response length delta detected")
    if signals.get("header_misconfig"):
        return clip("Security header misconfiguration signal")
    return clip("No strong signal")
