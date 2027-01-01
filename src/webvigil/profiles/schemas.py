from __future__ import annotations

from pydantic import BaseModel, Field


class ProfileOut(BaseModel):
    """
    Schema returned by GET /api/config/profiles.

    Used by the frontend to populate the profile selector and by the API
    documentation.
    """

    id: str = Field(
        description="Profile identifier used in scan configuration. "
        "One of: 'passive_only', 'safe_active', 'advanced_authorized'"
    )
    name: str = Field(description="Human-readable profile name displayed in the UI")
    description: str = Field(description="Brief description of the profile's purpose and scope")
    allowed_checks: list[str] = Field(
        description="Complete list of check IDs permitted under this profile. "
        "A scan using this profile will only execute checks in this list. "
        "Combined with manual disabled_checks overrides."
    )
    enabled_kinds: list[str] = Field(
        description="Injection engine kinds that are auto-enabled for this profile. "
        "These affect the selected_kinds set passed to the injection engine."
    )
    limits: dict[str, int] = Field(
        default={},
        description=(
            "Per-check limits for injection engine passes (e.g., URL counts for XSS scans). "
            "Empty dict means no per-check limits."
        ),
    )
    auth_required_on_active: bool = Field(
        description="Whether this profile requires an authorization attestation "
        "when scan mode is set to ACTIVE. Profile C and B require this; Profile A does not."
    )
