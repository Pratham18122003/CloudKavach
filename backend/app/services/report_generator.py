"""CSV (formula-injection safe) and PDF audit report generators for CloudKavach."""

from __future__ import annotations

import csv
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.aws_account import AWSAccount
from app.models.finding import Finding
from app.models.scan import Scan

# Characters that spreadsheet applications interpret as formulas or command triggers.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational")


def sanitize_csv_cell(value: object) -> str:
    """Neutralize CSV formula injection by prefixing dangerous leading characters with `'`."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    if text.startswith(_FORMULA_PREFIXES) or text.lstrip().startswith(("=", "+", "-", "@")):
        return f"'{text}"
    return text


def generate_csv_report(
    *,
    scan: Scan,
    account: AWSAccount | None,
    findings: list[Finding],
    output_path: Path,
) -> Path:
    """Write a formula-safe UTF-8 CSV report of scan findings."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    account_label = account.label if account else "Unknown"
    aws_account_id = account.aws_account_id if account else ""

    headers = [
        "scan_id",
        "aws_account_label",
        "aws_account_id",
        "check_id",
        "title",
        "severity",
        "status_code",
        "is_muted",
        "workflow_status",
        "service",
        "region",
        "resource_id",
        "status_detail",
        "remediation",
    ]

    with output_path.open("w", encoding="utf-8", newline="", buffering=65536) as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        for item in findings:
            effective_status = "MUTED" if item.is_muted else item.status_code
            row = [
                str(scan.id),
                account_label,
                aws_account_id or "",
                item.check_id,
                item.title,
                item.severity,
                effective_status,
                "true" if item.is_muted else "false",
                item.workflow_status,
                item.service,
                item.region,
                item.resource_id,
                item.status_detail or "",
                item.remediation_desc or "",
            ]
            writer.writerow([sanitize_csv_cell(col) for col in row])

        finops_data = scan.finops_report if isinstance(scan.finops_report, dict) else None
        for fin in (finops_data or {}).get("findings", []):
            savings = float(fin.get("estimated_monthly_savings_usd") or 0.0)
            fin_row = [
                str(scan.id),
                account_label,
                aws_account_id or "",
                str(fin.get("check_id") or "finops_waste"),
                f"[FINOPS HEURISTIC ESTIMATE ~${savings:.2f}/mo] {fin.get('title') or ''}",
                str(fin.get("severity") or "Medium"),
                "FINOPS_WASTE",
                "false",
                "open",
                str(fin.get("service") or "ec2"),
                str(fin.get("region") or "us-east-1"),
                str(fin.get("resource_id") or ""),
                str(fin.get("detail") or ""),
                str(fin.get("remediation") or ""),
            ]
            writer.writerow([sanitize_csv_cell(col) for col in fin_row])

    return output_path


def generate_pdf_report(
    *,
    scan: Scan,
    account: AWSAccount | None,
    findings: list[Finding],
    output_path: Path,
) -> Path:
    """Generate an executive CloudKavach PDF security audit report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "KavachTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "KavachSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "KavachSection",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=10,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "KavachCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1E293B"),
    )

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=LETTER,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title="CloudKavach AWS Security Audit Report",
    )

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    account_name = escape(account.label if account else "Unknown Account")
    aws_id = escape(account.aws_account_id or "Not Validated") if account else "Unknown"
    score_display = f"{scan.score:.1f}%" if scan.score is not None else "N/A"

    story: list[object] = [
        Paragraph("CloudKavach — AWS Security Audit Report", title_style),
        Paragraph(
            f"Generated {generated_at} • Account: <b>{account_name}</b> ({aws_id}) • Scan ID: {scan.id}",
            subtitle_style,
        ),
    ]

    summary_data = [
        ["Security Score", "Passed Weight", "Failed Weight", "Total Checks", "Failed (Non-Muted)"],
        [
            score_display,
            str(scan.passed_weight),
            str(scan.failed_weight),
            str(scan.total_findings),
            str(scan.failed_findings),
        ],
    ]
    summary_table = Table(summary_data, colWidths=[1.4 * inch] * 5)
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#F1F5F9")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([summary_table, Spacer(1, 14)])

    failed_non_muted = [f for f in findings if f.status_code == "FAIL" and not f.is_muted]
    sev_counts = Counter(f.severity for f in failed_non_muted)

    story.append(Paragraph("Failed Findings by Severity", section_style))
    sev_rows = [["Severity", "Failed Count"]] + [
        [sev, str(sev_counts.get(sev, 0))] for sev in _SEVERITY_ORDER
    ]
    sev_table = Table(sev_rows, colWidths=[2.5 * inch, 1.5 * inch], hAlign="LEFT")
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.extend([sev_table, Spacer(1, 14)])

    story.append(Paragraph("Failed Findings Detail", section_style))
    if not failed_non_muted:
        story.append(Paragraph("No non-muted failed findings were detected in this scan.", styles["Normal"]))
    else:
        detail_rows: list[list[object]] = [
            ["Severity", "Service / Region", "Check & Resource", "Workflow", "Remediation"]
        ]
        for item in failed_non_muted[:150]:
            check_block = Paragraph(
                f"<b>{escape(item.check_id)}</b><br/>{escape(item.resource_id)}",
                cell_style,
            )
            rem_block = Paragraph(
                escape((item.remediation_desc or "Follow AWS best practices.")[:260]),
                cell_style,
            )
            detail_rows.append(
                [
                    Paragraph(escape(item.severity), cell_style),
                    Paragraph(f"{escape(item.service)}<br/>{escape(item.region)}", cell_style),
                    check_block,
                    Paragraph(escape(item.workflow_status.replace("_", " ")), cell_style),
                    rem_block,
                ]
            )
        detail_table = Table(
            detail_rows,
            colWidths=[0.75 * inch, 1.05 * inch, 2.35 * inch, 0.85 * inch, 2.4 * inch],
            repeatRows=1,
        )
        detail_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(detail_table)

    finops_data = scan.finops_report if isinstance(scan.finops_report, dict) else None
    finops_findings = (finops_data or {}).get("findings", [])
    finops_summary = (finops_data or {}).get("summary", {})
    if finops_data is not None:
        story.extend([Spacer(1, 14), Paragraph("FinOps Cost-Waste Summary (Heuristic Estimate)", section_style)])
        disclaimer = escape(
            str(
                finops_summary.get("estimate_disclaimer")
                or "Heuristic monthly savings estimate; not guaranteed AWS billing truth."
            )
        )
        story.append(Paragraph(disclaimer, subtitle_style))
        est_mo = float(finops_summary.get("estimated_monthly_savings_usd") or 0.0)
        est_yr = float(finops_summary.get("estimated_annual_savings_usd") or 0.0)
        tag_pct = finops_summary.get("tag_compliance_percent")
        tag_display = f"{float(tag_pct):.1f}%" if tag_pct is not None else "N/A"
        fin_sum_table = Table(
            [
                ["FinOps Findings", "Est. Monthly Savings", "Est. Annual Savings", "Tag Compliance", "Mode"],
                [
                    str(len(finops_findings)),
                    f"~${est_mo:.2f}/mo",
                    f"~${est_yr:.2f}/yr",
                    tag_display,
                    escape(str(finops_data.get("mode") or "mock")),
                ],
            ],
            colWidths=[1.35 * inch, 1.55 * inch, 1.55 * inch, 1.35 * inch, 1.2 * inch],
        )
        fin_sum_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.extend([fin_sum_table, Spacer(1, 10)])
        if finops_findings:
            fin_rows: list[list[object]] = [["Severity", "Category", "Resource", "Est. Savings", "Recommendation"]]
            for fin in finops_findings[:50]:
                savings = float(fin.get("estimated_monthly_savings_usd") or 0.0)
                savings_cell = f"~${savings:.2f}/mo" if savings > 0 else "Governance"
                fin_rows.append(
                    [
                        Paragraph(escape(str(fin.get("severity") or "")), cell_style),
                        Paragraph(escape(str(fin.get("category") or "")), cell_style),
                        Paragraph(escape(str(fin.get("resource_id") or "")), cell_style),
                        Paragraph(savings_cell, cell_style),
                        Paragraph(escape(str(fin.get("remediation") or "")[:200]), cell_style),
                    ]
                )
            fin_table = Table(
                fin_rows,
                colWidths=[0.75 * inch, 1.1 * inch, 1.8 * inch, 0.95 * inch, 2.8 * inch],
                repeatRows=1,
            )
            fin_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(fin_table)

    doc.build(story)
    return output_path
