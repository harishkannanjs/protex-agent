"""Pydantic request/response schemas for the Protex API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ScanRequest(BaseModel):
    """Payload for POST /scan: the page the agent is about to read."""

    model_config = ConfigDict(extra="ignore")

    url: str = Field(
        default="",
        max_length=8192,
        description="Absolute http(s) URL of the page to scan.",
        examples=["https://example.com/privacy"],
    )
    trigger: str = Field(
        default="manual",
        description="Initiating context: 'manual' or 'agent_mode'.",
    )


class ScanResponse(BaseModel):
    """Result of a successful scan. Blocked scans return 403/503 instead."""

    status: str = Field(description='Compatibility outcome: "unknown" or "sanitized", not a safety verdict.')
    policy_url: str = Field(
        description=(
            "URL of a retrieved policy document, or empty when none was located. "
            "An ordinary page is never substituted for a policy."
        ),
    )
    fetch_method: str = Field(
        description=(
            'Fetch tier that produced the analyzed document: "httpx" or '
            '"curl_cffi".'
        ),
    )
    platform_name: str = Field(
        default="",
        description="Extracted human-friendly platform/brand name (e.g. 'Google', 'Slack', 'GitHub').",
    )
    policy_verdict: str = Field(
        default="",
        description="Summary verdict explaining whether the policy is OK or NOT OK.",
    )
    policy_risk: str = Field(
        default="",
        description=(
            "Human-readable clause/detail for the UI; an empty string means no "
            "policy finding was reported."
        ),
    )
    risk_level: str = Field(
        default="UNKNOWN",
        description=(
            'Gemini severity classification: "SAFE", "MEDIUM", "HIGH", '
            '"NONE", or "UNKNOWN" when analysis was unavailable.'
        ),
    )
    breach_status: str = Field(
        default="success",
        description=(
            'Breach lookup outcome: "success" or "error". An error means '
            'breach evidence is unavailable, not that no breaches were found.'
        ),
    )
    breach_found: bool = Field(
        description=(
            "Whether XposedOrNot reported a public breach for the target domain."
        )
    )
    breach_count: int = Field(
        default=0,
        description="Number of public breach incidents reported for the domain.",
    )
    breach_names: list[str] = Field(
        default_factory=list,
        description="Bounded list of breach identifiers (for example, 'Adobe').",
    )
    breach_tags: str = Field(
        default="",
        description="Comma-separated exposed-data categories for the metadata pill.",
    )
    breach_year: str = Field(
        default="",
        description="Most recent breach year reported by XposedOrNot.",
    )
    breach_records: int = Field(
        default=0,
        description="Sum of exposed records reported across the breach incidents.",
    )
    breach_checksum: str = Field(
        default="",
        description=(
            "SHA-256 over the normalized breach evidence; empty when the lookup "
            "failed before producing a report."
        ),
    )
    draft_request_url: str = Field(
        default="",
        description=(
            "Reserved compatibility field. Automatic drafts are disabled until "
            "applicability, sourced contacts, and user jurisdiction are established."
        ),
    )


class KillResponse(BaseModel):
    """Result of a kill-switch state change."""

    status: str = Field(description='New switch state: "terminated" or "active".')
    generation: int = Field(default=0, ge=0)


class ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_generation: int = Field(ge=0)


RetrievalState = Literal[
    "retrieved", "blocked", "timeout", "unsupported", "too_large",
    "rendering_required", "failed",
]


class PolicyContext(BaseModel):
    """User-supplied scope, never inferred from a country-code suffix."""

    model_config = ConfigDict(extra="forbid")
    audience: str | None = Field(default=None, max_length=100)
    product: str | None = Field(default=None, max_length=200)
    region: str | None = Field(default=None, max_length=100)
    language: str | None = Field(default=None, max_length=50)


class ScanV2Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")
    url: str = Field(min_length=1, max_length=8192)
    trigger: str = Field(default="manual", max_length=50, description="Initiation trigger: manual or agent_mode")
    context: PolicyContext = Field(default_factory=PolicyContext)
    selection_token: str | None = Field(
        default=None,
        min_length=20,
        max_length=128,
        description="Short-lived server-issued token for explicit candidate selection.",
    )
    candidate_id: str | None = Field(
        default=None,
        pattern=r"^doc-[a-f0-9]{20}$",
        description="Candidate document ID from the token's discovery result.",
    )

    @model_validator(mode="after")
    def _selection_fields_pair(self) -> "ScanV2Request":
        if (self.selection_token is None) != (self.candidate_id is None):
            raise ValueError("selection_token and candidate_id must be supplied together")
        return self


class CaptureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")
    url: str = Field(min_length=1, max_length=8192)
    captured_html: str = Field(max_length=2_000_000, description="Visible text/HTML from the rendered tab.")
    sha256_digest: str = Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")
    context: PolicyContext = Field(default_factory=PolicyContext)


class ScanSecurity(BaseModel):
    original_page_state: RetrievalState | Literal["not_checked"] = "not_checked"
    kill_switch_state: Literal["clear", "engaged", "unresolved"] = Field(
        default="clear",
        description="Unresolved means the retrieval deadline expired with security inspection incomplete; it is not clearance.",
    )
    cloaked_content_detected: bool = False


class PolicyDocument(BaseModel):
    """Retrieval is evidence of availability, not evidence of applicability."""

    document_id: str
    requested_url: str
    final_url: str = ""
    source: Literal["http", "browser_snapshot"] = "http"
    type: Literal[
        "privacy_policy", "privacy_supplement", "cookie_policy", "terms",
        "audience_notice", "legal_hub", "unknown",
    ] = "unknown"
    title: str = ""
    audience: str = "unknown"
    applicability: Literal["unverified", "excluded"] = "unverified"
    retrieval_state: RetrievalState = "failed"
    timestamp: str | None = None
    content_hash: str = ""
    fetch_method: str = ""
    selected: bool = False
    rejection_reason: str = ""
    selection_reason: str = ""
    discovery_source: str = ""
    discovery_chain: list[str] = Field(default_factory=list)
    link_label: str = ""
    product: str = ""
    language: str = ""
    stated_region: str = ""
    external_host: bool = False
    ownership_evidence: str = ""
    content_type: str = ""
    charset: str = ""
    byte_count: int | None = Field(default=None, ge=0)


class DiscoveryOutcome(BaseModel):
    state: Literal[
        "located", "selection_needed", "not_found", "blocked", "rendering_required", "partial",
    ] = "not_found"
    candidates: list[PolicyDocument] = Field(default_factory=list)
    selected_document_ids: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    selection_token: str | None = Field(default=None, max_length=128)


class AnalysisCoverage(BaseModel):
    declared_document_ids: list[str] = Field(default_factory=list)
    eligible_sections: int | None = Field(default=None, ge=0)
    processed_sections: int = Field(default=0, ge=0)
    failed_sections: int = Field(default=0, ge=0)
    skipped_sections: int = Field(default=0, ge=0)
    processed_excerpts: int = Field(default=0, ge=0)
    stop_reasons: list[str] = Field(default_factory=list)


class PolicySection(BaseModel):
    section_id: str
    document_id: str
    heading: str = "General"
    text: str
    start_offset: int = 0
    end_offset: int = 0
    context_before: str = ""
    context_after: str = ""


class CanonicalDocument(BaseModel):
    document_id: str
    canonical_text: str
    sections: list[PolicySection] = Field(default_factory=list)


class PolicyFinding(BaseModel):
    category: Literal[
        "collection", "sharing_and_sale", "advertising_and_tracking", "retention",
        "user_rights", "international_transfers", "children", "automated_decisions", "other",
    ]
    explanation: str
    potential_concern_level: Literal["low", "medium", "high"]
    document_id: str
    section_id: str
    exact_quote: str
    source_location: str
    applicability_caveats: list[str] = Field(default_factory=list)


class AnalysisOutcome(BaseModel):
    state: Literal["complete", "partial", "unavailable", "not_started"] = "not_started"
    coverage: AnalysisCoverage = Field(default_factory=AnalysisCoverage)
    findings: list[PolicyFinding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    summary: str = "No policy text was analyzed."


class PdfPageOutcome(BaseModel):
    page_number: int
    state: Literal["extracted", "encrypted", "image_only", "unreadable", "skipped"]
    text: str = ""
    error: str = ""


class PdfParseResult(BaseModel):
    state: Literal["success", "encrypted", "image_only", "unsupported", "too_large", "failed", "timeout"]
    total_pages: int = 0
    extracted_pages: int = 0
    total_characters: int = 0
    pages: list[PdfPageOutcome] = Field(default_factory=list)
    error_message: str = ""


class BreachEvidence(BaseModel):
    found: bool = False
    count: int = 0
    names: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    latest_year: str = ""
    exposed_records: int = 0
    checksum: str = ""


class BreachOutcome(BaseModel):
    state: Literal["success", "unavailable"] = "unavailable"
    evidence: BreachEvidence = Field(default_factory=BreachEvidence)


class ActionEligibility(BaseModel):
    eligible: bool = False
    reasons: list[str] = Field(default_factory=lambda: [
        "Policy applicability and full section coverage have not been established.",
        "A sourced contact, user jurisdiction, and human draft review are required.",
    ])
    sourced_contact_emails: list[str] = Field(default_factory=list)
    supported_jurisdictions: list[str] = Field(default_factory=lambda: [
        "GDPR (EU/EEA/UK)", "CCPA/CPRA (California)", "LGPD (Brazil)", "General Request"
    ])


class ScanV2Response(BaseModel):
    request_id: str
    scan_id: str
    requested_url: str
    security: ScanSecurity = Field(default_factory=ScanSecurity)
    discovery: DiscoveryOutcome = Field(default_factory=DiscoveryOutcome)
    documents: list[PolicyDocument] = Field(default_factory=list)
    analysis: AnalysisOutcome = Field(default_factory=AnalysisOutcome)
    breach: BreachOutcome = Field(default_factory=BreachOutcome)
    actions: ActionEligibility = Field(default_factory=ActionEligibility)


class ExposureAuditRequest(BaseModel):
    """User-supplied identity criteria to audit across public & breach datasets."""

    name: str = Field(default="", max_length=128)
    dob: str = Field(default="", max_length=32)
    email: str = Field(default="", max_length=256)
    username: str = Field(default="", max_length=128)
    phone: str = Field(default="", max_length=32)
    card_bin: str = Field(default="", max_length=8)
    card_last4: str = Field(default="", max_length=4)
    image_hash: str = Field(default="", max_length=128)
    hour_cycle: int = Field(default=0, ge=0)


class BreachExposureItem(BaseModel):
    """Single incident where user data was exposed in a public or dark web leak."""

    breach: str
    domain: str = ""
    year: str = ""
    records: int = 0
    data_classes: list[str] = Field(default_factory=list)
    details: str = ""
    references: str = ""
    password_risk: str = "unknown"
    verified: str = "No"


class FootprintItem(BaseModel):
    """Public platform account or handle presence identified via OSINT enumeration."""

    platform: str
    url: str
    exists: bool = False
    category: str = "public_profile"


class FinancialExposureResult(BaseModel):
    """Financial payment and card exposure analysis."""

    bin: str = ""
    last4: str = ""
    brand: str = "Unknown"
    issuer: str = "Unknown"
    card_type: str = "Unknown"
    country: str = ""
    compromised_in_breaches: bool = False
    compromised_breach_names: list[str] = Field(default_factory=list)


class AvatarExposureResult(BaseModel):
    """Avatar and photo digital footprint audit."""

    avatar_found: bool = False
    avatar_url: str = ""
    profile_found: bool = False
    profile_url: str = ""


class ExposureAuditResponse(BaseModel):
    """Unified evidence-grounded exposure verdict produced by the audit engine and Agent."""

    safe: bool = True
    overall_risk: Literal["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "SAFE"
    verdict: str = "You are safe still now."
    summary: str = "No active exposures detected across surveyed breach ledgers, paste repositories, or indexed public profiles."
    total_breaches: int = 0
    total_pastes: int = 0
    total_footprints: int = 0
    breaches: list[BreachExposureItem] = Field(default_factory=list)
    footprints: list[FootprintItem] = Field(default_factory=list)
    financial: FinancialExposureResult | None = None
    avatar: AvatarExposureResult | None = None
    agent_recommendations: list[str] = Field(default_factory=list)
    checked_targets: list[str] = Field(default_factory=list)
    hour_cycle: int = 0
    cycle_theme: str = "All Vectors"
    hourly_rotation_info: str = ""

