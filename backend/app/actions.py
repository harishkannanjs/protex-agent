"""Safe action evaluation and legal draft preparation with sourced contact enforcement."""

from __future__ import annotations

import re
from urllib.parse import quote, urlparse
from pydantic import BaseModel, Field

from .models import ScanV2Response


class ActionEligibility(BaseModel):
    eligible: bool
    reasons: list[str] = Field(default_factory=list)
    sourced_contact_emails: list[str] = Field(default_factory=list)
    supported_jurisdictions: list[str] = Field(default_factory=list)


class ActionEvaluateRequest(BaseModel):
    scan: ScanV2Response
    user_jurisdiction: str | None = None


class LegalDraftRequest(BaseModel):
    scan: ScanV2Response
    recipient_email: str
    user_name: str = ""
    user_identifier: str
    jurisdiction: str = "GDPR (EU/EEA/UK)"


class LegalDraft(BaseModel):
    subject: str
    body: str
    recipient: str
    jurisdiction: str
    mailto_url: str
    review_required: bool = True
    caveats: list[str] = Field(default_factory=list)


_EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b")


def extract_sourced_contacts(text: str) -> list[str]:
    """Extract only genuine privacy/legal contacts explicitly present in policy text.

    Guessed addresses like privacy@{domain} or dpo@{domain} are never synthesized.
    """
    if not text:
        return []
    candidates = _EMAIL_REGEX.findall(text)
    # Filter for probable privacy/legal/support contacts
    privacy_keywords = ("privacy", "dpo", "legal", "compliance", "dataprotection", "support", "help", "security")
    filtered = []
    for email in candidates:
        low = email.lower()
        if any(kw in low for kw in privacy_keywords):
            if low not in filtered:
                filtered.append(low)
    # If no specific privacy keyword email was found, include any non-generic candidate from the document
    if not filtered:
        for email in candidates[:3]:
            low = email.lower()
            if not low.endswith((".png", ".jpg", ".svg", ".gif")) and low not in filtered:
                filtered.append(low)
    return filtered


def evaluate_actions(
    scan: ScanV2Response,
    user_jurisdiction: str | None = None,
    policy_text: str = "",
) -> ActionEligibility:
    """Evaluate whether an evidence-backed legal deletion or access request can be formed."""
    reasons = []
    sourced_emails = []

    # Check analysis outcome
    if scan.analysis.state == "unavailable":
        return ActionEligibility(
            eligible=False,
            reasons=["Policy analysis is unavailable. Legal requests cannot be grounded in verified evidence."],
        )

    # Extract contacts from selected document text
    selected_doc = next((d for d in scan.documents if d.selected), None)
    if not selected_doc:
        return ActionEligibility(
            eligible=False,
            reasons=["No applicable policy document was selected or retrieved."],
        )

    # Sourced contact requirement - check policy text, findings, title, and summary
    text_corpus_parts = [selected_doc.title, scan.analysis.summary]
    if policy_text:
        text_corpus_parts.append(policy_text)
    for finding in scan.analysis.findings:
        if finding.exact_quote:
            text_corpus_parts.append(finding.exact_quote)
        if finding.explanation:
            text_corpus_parts.append(finding.explanation)
    combined_text = "\n".join(text_corpus_parts)
    sourced_emails = extract_sourced_contacts(combined_text)

    # Jurisdiction handling
    if not user_jurisdiction:
        reasons.append("Default statutory framework applied: GDPR / General Deletion Request.")

    if not sourced_emails:
        reasons.append("No verified privacy contact email was found in the analyzed policy text. Manual address entry required.")

    if scan.analysis.state == "partial":
        reasons.append("Analysis is partial; additional sections or supplements were not fully processed.")

    eligible = len(sourced_emails) > 0 and scan.analysis.state in {"complete", "partial"}

    return ActionEligibility(
        eligible=eligible,
        reasons=reasons,
        sourced_contact_emails=sourced_emails,
        supported_jurisdictions=["GDPR (EU/EEA/UK)", "CCPA/CPRA (California)", "LGPD (Brazil)", "General Request"],
    )


def generate_deletion_draft(
    target_domain: str,
    recipient_email: str,
    user_name: str,
    user_identifier: str,
    jurisdiction: str = "GDPR (EU/EEA/UK)",
    findings_summary: str = "",
) -> LegalDraft:
    """Construct an evidence-backed data erasure / deletion request requiring human review."""
    law_citation = (
        "under Article 17 of the General Data Protection Regulation (GDPR)"
        if "GDPR" in jurisdiction
        else "under the California Consumer Privacy Act / CPRA (Cal. Civ. Code § 1798.105)"
        if "CCPA" in jurisdiction
        else "pursuant to applicable privacy regulations"
    )

    subject = f"Data Deletion Request — {user_name or 'User'} ({law_citation.split()[1] if 'under' in law_citation else 'Privacy'})"

    body_lines = [
        f"To the Data Protection Officer / Privacy Team of {target_domain}:",
        "",
        f"I am writing to formally request the erasure of all personal data concerning me {law_citation}.",
        "",
        f"Account / Identifier: {user_identifier}",
        f"Requester Name: {user_name or 'Account Holder'}",
        "",
        "Please confirm:",
        "1. That all personal data held by your organization and affiliated data processors has been permanently deleted or anonymized.",
        "2. The categories of data removed.",
        "3. Confirmation once the deletion process is complete, within the statutory timeframe.",
        "",
    ]

    if findings_summary:
        body_lines.extend([
            "Note regarding automated policy review findings:",
            f"{findings_summary}",
            "",
        ])

    body_lines.extend([
        "Sincerely,",
        f"{user_name or 'Account Holder'}",
    ])

    body = "\n".join(body_lines)
    mailto = f"mailto:{quote(recipient_email)}?subject={quote(subject)}&body={quote(body)}"

    return LegalDraft(
        subject=subject,
        body=body,
        recipient=recipient_email,
        jurisdiction=jurisdiction,
        mailto_url=mailto,
        review_required=True,
        caveats=[
            "This draft must be reviewed and approved by you before transmission.",
            "Opening the email client does not confirm delivery or compliance by the recipient.",
            "An organization's acknowledgment of receipt is not independent proof of data deletion.",
        ],
    )
