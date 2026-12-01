"""Safe messages for errors crossing the scan worker/API boundary."""
import subprocess

from billiard.exceptions import SoftTimeLimitExceeded

from app.pipeline.ingest.url import InvalidRepoUrl
from app.services.clone import CloneError


class SafeScanFailure(RuntimeError):
    """Worker failure whose message is safe to expose."""


class ScanTimeout(SafeScanFailure):
    pass


class SyftError(SafeScanFailure):
    pass


class InvalidSbom(SafeScanFailure):
    pass


TIMEOUT_MESSAGE = "Scan timed out. Try a smaller repository or fewer files."
PARTIAL_MESSAGE = "Vulnerability assessment was incomplete. The SBOM is still available."


def is_timeout(exc: Exception) -> bool:
    # Follow explicit causes (e.g. GrypeError caused by TimeoutExpired).
    seen = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, (SoftTimeLimitExceeded, ScanTimeout, subprocess.TimeoutExpired)):
            return True
        if isinstance(current, CloneError) and current.error_code == 504:
            return True
        current = current.__cause__
    return False


def safe_failure(exc: Exception) -> SafeScanFailure:
    """Use fixed messages, never subprocess stderr or untrusted exception text."""
    if is_timeout(exc):
        return ScanTimeout(TIMEOUT_MESSAGE)
    if isinstance(exc, InvalidRepoUrl):
        return SafeScanFailure("Enter a valid public GitHub repository URL.")
    if isinstance(exc, CloneError):
        message = {
            404: "Repository not found or not public.",
            413: "Repository exceeds the allowed size.",
            429: "GitHub rate limit reached. Please try again later.",
            403: "GitHub access was denied or rate limited. Please try again later.",
        }.get(exc.error_code, "Could not clone the repository. Please try again.")
        return SafeScanFailure(message)
    if isinstance(exc, SyftError):
        return SyftError("Could not generate an SBOM. Please try again.")
    if isinstance(exc, InvalidSbom):
        return InvalidSbom("The scanner returned an invalid SBOM.")
    return SafeScanFailure("Scan failed. Please try again.")


def public_failure_message(exc) -> str:
    if not isinstance(exc, Exception):
        return "Scan failed. Please try again."
    if isinstance(exc, SafeScanFailure) and str(exc) in {
        TIMEOUT_MESSAGE,
        "Enter a valid public GitHub repository URL.",
        "Repository not found or not public.",
        "Repository exceeds the allowed size.",
        "GitHub rate limit reached. Please try again later.",
        "GitHub access was denied or rate limited. Please try again later.",
        "Could not clone the repository. Please try again.",
        "Could not generate an SBOM. Please try again.",
        "The scanner returned an invalid SBOM.",
    }:
        return str(exc)
    return str(safe_failure(exc))
