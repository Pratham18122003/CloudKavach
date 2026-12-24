"""CloudKavach custom security score model.

Weights:
- Critical: 10
- High: 6
- Medium: 3
- Low: 1

Formula:
    Score = passed_weight / (passed_weight + failed_weight) * 100

Excludes informational, manual, and muted results.
Returns score=None when passed_weight + failed_weight == 0.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 10,
    "high": 6,
    "medium": 3,
    "low": 1,
}


class ScorableFinding(Protocol):
    severity: str
    status_code: str
    is_muted: bool


@dataclass(frozen=True)
class ScoreBreakdown:
    score: float | None
    passed_weight: int
    failed_weight: int
    evaluated_count: int
    excluded_count: int


def compute_security_score(findings: Iterable[ScorableFinding]) -> ScoreBreakdown:
    """Calculate the CloudKavach weighted security score for a collection of findings."""
    passed_weight = 0
    failed_weight = 0
    evaluated_count = 0
    excluded_count = 0

    for item in findings:
        severity_key = str(item.severity or "").strip().lower()
        status_key = str(item.status_code or "").strip().upper()
        weight = SEVERITY_WEIGHTS.get(severity_key)

        if item.is_muted or status_key not in {"PASS", "FAIL"} or weight is None:
            excluded_count += 1
            continue

        evaluated_count += 1
        if status_key == "PASS":
            passed_weight += weight
        else:
            failed_weight += weight

    total_weight = passed_weight + failed_weight
    if total_weight == 0:
        score = None
    else:
        score = round((passed_weight / total_weight) * 100.0, 2)

    return ScoreBreakdown(
        score=score,
        passed_weight=passed_weight,
        failed_weight=failed_weight,
        evaluated_count=evaluated_count,
        excluded_count=excluded_count,
    )
