import json
import logging
import subprocess
from uuid import uuid4

from billiard.exceptions import SoftTimeLimitExceeded

from app.pipeline.ingest.url import InvalidRepoUrl
from app.services.clone import CloneError
from app.services.scan_errors import (
    InvalidSbom, ScanTimeout, SyftError, TIMEOUT_MESSAGE, public_failure_message, safe_failure,
)
from app.services.scan_logging import ScanFormatter, redact, scan_context, stage


def test_safe_error_mapping():
    assert isinstance(safe_failure(SoftTimeLimitExceeded()), ScanTimeout)
    assert str(safe_failure(subprocess.TimeoutExpired("secret", 1))) == TIMEOUT_MESSAGE
    assert str(safe_failure(CloneError("secret", 504))) == TIMEOUT_MESSAGE
    assert "not found" in str(safe_failure(CloneError("secret", 404)))
    assert "valid public GitHub" in str(safe_failure(InvalidRepoUrl("secret")))
    assert isinstance(safe_failure(SyftError("secret")), SyftError)
    assert isinstance(safe_failure(InvalidSbom("secret")), InvalidSbom)
    assert "secret" not in str(safe_failure(RuntimeError("secret")))
    assert "secret" not in public_failure_message(RuntimeError("secret"))


def test_token_redaction(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "custom-credential-123")
    raw = "https://user:pass@github.com token=abc123 Bearer xyz789 ghp_abcdef custom-credential-123"
    sanitized = redact(raw)
    for secret in ("user:pass", "abc123", "xyz789", "ghp_abcdef", "custom-credential-123"):
        assert secret not in sanitized


def test_structured_log_contains_context_and_stage_duration():
    import io
    logger = logging.getLogger("test.scan.structured")
    logger.setLevel(logging.INFO)
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(ScanFormatter())
    logger.addHandler(handler)
    scan_id = str(uuid4())
    try:
        with scan_context(scan_id):
            with stage(logger, "matching"):
                logger.info("token=abc123")
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert all(record["scan_id"] == scan_id for record in records)
        assert "abc123" not in stream.getvalue()
        assert records[-1]["stage"] == "matching"
        assert records[-1]["duration_seconds"] >= 0
    finally:
        logger.removeHandler(handler)


def test_wrapped_timeout_is_not_an_ordinary_scanner_failure():
    from app.run_grype import GrypeError
    from app.services.scan_errors import is_timeout
    try:
        try:
            raise subprocess.TimeoutExpired("grype", 1)
        except subprocess.TimeoutExpired as exc:
            raise GrypeError("scanner timeout") from exc
    except GrypeError as exc:
        assert is_timeout(exc)
        assert isinstance(safe_failure(exc), ScanTimeout)
