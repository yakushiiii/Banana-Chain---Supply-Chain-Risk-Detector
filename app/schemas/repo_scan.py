"""Request and acknowledgement contracts for the asynchronous repo scan API.

ScanCreate intentionally continues to accept missing URLs for legacy upload flows.
"""

from uuid import UUID

from pydantic import BaseModel, HttpUrl, field_validator

from app.pipeline.ingest.url import (
    InvalidRepoUrl,
    validate_and_normalize_github_url,
)

from .scan import ScanStatus


class RepoScanCreate(BaseModel):
    """POST /scans requires an HTTPS GitHub owner/repository URL."""

    repo_url: HttpUrl

    @field_validator("repo_url", mode="before")
    @classmethod
    def validate_repo_url(cls, raw_url: str) -> str:
        try:
            _, owner, name = validate_and_normalize_github_url(raw_url)
        except InvalidRepoUrl as exc:
            raise ValueError(str(exc)) from exc

        return f"https://github.com/{owner.lower()}/{name.lower()}"


class ScanAccepted(BaseModel):
    """Acknowledgement returned before the worker starts processing."""

    scan_id: UUID
    status: ScanStatus