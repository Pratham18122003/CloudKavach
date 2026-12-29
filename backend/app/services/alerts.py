"""Opt-in Slack-compatible webhook alert dispatcher with strict secret redaction."""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger("cloudkavach.alerts")

_SECRET_PATTERNS = (
    re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._-]+"),
    re.compile(r"://[^:/@\s]+:[^@\s]+@"),
    re.compile(r"(?i)(aws_secret_access_key|secret_key|token|password)\s*[:=]\s*[^\s,;]+"),
)


def redact_secrets(text: str) -> str:
    """Mask credential-like tokens, connection passwords, and AWS key prefixes."""
    cleaned = text
    cleaned = _SECRET_PATTERNS[0].sub(r"\1****************", cleaned)
    cleaned = _SECRET_PATTERNS[1].sub(r"\1[REDACTED]", cleaned)
    cleaned = _SECRET_PATTERNS[2].sub("://[REDACTED]@", cleaned)
    cleaned = _SECRET_PATTERNS[3].sub(r"\1=[REDACTED]", cleaned)
    return cleaned


def redact_webhook_url(webhook_url: str) -> str:
    """Return scheme + host with masked path so webhook secrets never appear in logs."""
    try:
        parts = urlsplit(webhook_url.strip())
    except ValueError:
        return "[REDACTED_WEBHOOK]"
    if not parts.scheme or not parts.netloc:
        return "[REDACTED_WEBHOOK]"
    return urlunsplit((parts.scheme, parts.netloc, "/[REDACTED]", "", ""))


@dataclass(frozen=True)
class AlertTriggerSummary:
    triggered: bool
    reasons: list[str]
    payload: dict[str, Any]


def build_slack_alert_payload(
    *,
    scan_id: str,
    account_label: str,
    security_score: float | None,
    previous_score: float | None,
    critical_high_count: int,
    waste_savings_usd: float,
    high_severity_threshold: int = 1,
    waste_threshold_usd: float = 25.0,
    alert_on_regression: bool = True,
) -> AlertTriggerSummary:
    """Evaluate alert thresholds and construct a Slack-compatible JSON webhook payload."""
    reasons: list[str] = []
    if critical_high_count >= high_severity_threshold:
        reasons.append(
            f"{critical_high_count} Critical/High findings detected (threshold >= {high_severity_threshold})"
        )
    if waste_savings_usd >= waste_threshold_usd:
        reasons.append(
            f"Estimated FinOps waste ~${waste_savings_usd:.2f}/mo (heuristic, threshold >= ${waste_threshold_usd:.2f}/mo)"
        )
    score_delta: float | None = None
    if security_score is not None and previous_score is not None:
        score_delta = round(security_score - previous_score, 2)
        if alert_on_regression and score_delta < 0:
            reasons.append(
                f"Security posture regression ({score_delta:+.2f}% vs previous scan {previous_score:.1f}%)"
            )

    safe_label = redact_secrets(account_label)
    score_text = f"{security_score:.1f}%" if security_score is not None else "N/A"
    delta_text = f" ({score_delta:+.2f}%)" if score_delta is not None else ""

    fields = [
        {"title": "Account", "value": safe_label, "short": True},
        {"title": "Security Score", "value": f"{score_text}{delta_text}", "short": True},
        {"title": "Critical / High Failures", "value": str(critical_high_count), "short": True},
        {
            "title": "Est. FinOps Savings (Heuristic)",
            "value": f"~${waste_savings_usd:.2f}/mo",
            "short": True,
        },
    ]

    summary_lines = "\n".join(f"• {redact_secrets(r)}" for r in reasons) or "No alert threshold breached."
    payload: dict[str, Any] = {
        "text": f"CloudKavach Alert — {safe_label} (Scan {scan_id[:8]})",
        "attachments": [
            {
                "color": "#e5484d" if critical_high_count > 0 or (score_delta is not None and score_delta < 0) else "#d97706",
                "title": f"Scan {scan_id[:8]} Alert Summary",
                "text": summary_lines,
                "fields": fields,
                "footer": "CloudKavach DevOps + FinOps Audit (FinOps figures are heuristic estimates)",
            }
        ],
    }

    return AlertTriggerSummary(
        triggered=bool(reasons),
        reasons=reasons,
        payload=payload,
    )


def dispatch_webhook_alert(
    *,
    webhook_url: str | None,
    summary: AlertTriggerSummary,
    enabled: bool = False,
    dry_run: bool = False,
    sender: Callable[[str, dict[str, Any]], int] | None = None,
) -> dict[str, Any]:
    """Send an alert payload if enabled and triggered, redacting webhook URLs in output."""
    if not summary.triggered:
        return {"sent": False, "reason": "threshold_not_met", "reasons": []}

    if not enabled:
        return {"sent": False, "reason": "alerts_disabled", "reasons": summary.reasons}

    if dry_run or not webhook_url:
        return {
            "sent": False,
            "dry_run": True,
            "reason": "dry_run" if dry_run else "missing_webhook_url",
            "target": redact_webhook_url(webhook_url or ""),
            "reasons": summary.reasons,
            "payload": summary.payload,
        }

    masked_target = redact_webhook_url(webhook_url)
    if not webhook_url.startswith(("https://", "http://")):
        logger.warning("Refused alert dispatch to invalid webhook scheme (%s).", masked_target)
        return {"sent": False, "reason": "invalid_webhook_scheme", "target": masked_target}

    if sender is not None:
        status_code = sender(webhook_url, summary.payload)
        return {
            "sent": 200 <= status_code < 300,
            "status_code": status_code,
            "target": masked_target,
            "reasons": summary.reasons,
        }

    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(summary.payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "CloudKavach-Alerts/0.4"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - scheme validated above
            return {
                "sent": 200 <= resp.status < 300,
                "status_code": resp.status,
                "target": masked_target,
                "reasons": summary.reasons,
            }
    except urllib.error.URLError as exc:
        logger.warning("Alert webhook failed for %s: %s", masked_target, exc.__class__.__name__)
        return {
            "sent": False,
            "reason": f"delivery_error:{exc.__class__.__name__}",
            "target": masked_target,
        }
