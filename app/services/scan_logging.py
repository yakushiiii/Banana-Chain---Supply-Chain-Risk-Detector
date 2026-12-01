"""Scan-scoped structured logs without exposing subprocess output or tokens."""
import json
import logging
import os
import re
from contextlib import contextmanager
from contextvars import ContextVar
from time import monotonic

from celery.signals import after_setup_logger, after_setup_task_logger

scan_id_var = ContextVar("scan_id", default=None)

# Common credentials, URL userinfo, auth headers and token-like assignments.
_PATTERNS = (
    (re.compile(r"(?i)(https?://)[^\s/@]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)\b"), "[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=\-]+"), r"\1 [REDACTED]"),
    (re.compile(r'''(?ix)(["']?(?:[\w-]*(?:token|password|secret|api[_-]?key))["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&,;]+)'''), r"\1[REDACTED]"),
)


def redact(value: str) -> str:
    # Also redact configured credentials even if they have no recognizable prefix.
    for name, secret in os.environ.items():
        if secret and len(secret) >= 4 and any(
            key in name.upper() for key in ("TOKEN", "PASSWORD", "SECRET", "API_KEY")
        ):
            value = value.replace(secret, "[REDACTED]")
    for pattern, replacement in _PATTERNS:
        value = pattern.sub(replacement, value)
    return value


class ScanFormatter(logging.Formatter):
    def __init__(self, fallback=None):
        super().__init__()
        self.fallback = fallback or logging.Formatter()

    def format(self, record):
        scan_id = scan_id_var.get()
        if scan_id is None:
            return self.fallback.format(record)
        payload = {
            "timestamp": self.formatTime(record),
            "level": record.levelname,
            "logger": record.name,
            "scan_id": scan_id,
            "message": redact(record.getMessage()),
        }
        # Avoid emitting arbitrary exception text/tracebacks from dependencies.
        if record.exc_info and record.exc_info[0]:
            payload["error_type"] = record.exc_info[0].__name__
        for key in ("stage", "duration_seconds", "outcome"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(payload, ensure_ascii=False)


def _install_formatter(logger):
    for handler in logger.handlers:
        if not isinstance(handler.formatter, ScanFormatter):
            handler.setFormatter(ScanFormatter(handler.formatter))


@after_setup_logger.connect
@after_setup_task_logger.connect
def configure_scan_logging(logger, **kwargs):
    _install_formatter(logger)


@contextmanager
def scan_context(scan_id):
    token = scan_id_var.set(str(scan_id))
    try:
        # Covers direct/eager execution as well as normal Celery workers.
        _install_formatter(logging.getLogger())
        yield
    finally:
        scan_id_var.reset(token)


@contextmanager
def stage(logger, name):
    start = monotonic()
    outcome = "failed"
    try:
        yield
        outcome = "ok"
    finally:
        logger.info("Scan stage finished", extra={
            "stage": name,
            "duration_seconds": round(monotonic() - start, 3),
            "outcome": outcome,
        })
