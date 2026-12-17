from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)

from pathlib import Path
from xml.sax.saxutils import escape
from datetime import datetime
from security.time_utils import format_eat, utc_now


# ============================================================
# REPORT DIRECTORY
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

REPORT_DIRECTORY = BASE_DIR / "generated_reports"

REPORT_DIRECTORY.mkdir(
    exist_ok=True
)


# ============================================================
# REPORT GENERATION
# ============================================================

def generate_forensic_report(
    event,
    device,
    observations,
    integrity=None,
    metadata_correlation=None
):
    """
    Generate a PDF forensic report for one security event.
    """

    event_id = event[0]

    event_type = event[1]

    ip_address = event[2]

    mac_address = event[3]

    detection_timestamp = event[4]

    severity = event[5]

    description = event[6]

    status = event[7]

    classification = event[8]

    investigation_notes = event[9]

    resolution_notes = event[10]

    investigated_at = event[11]

    resolved_at = event[12]


    # --------------------------------------------------------
    # Device information
    # --------------------------------------------------------

    if device:

        device_id = device[0]

        device_ip = device[1]

        device_mac = device[2]

        hostname = device[3]

        device_status = device[4]

        first_seen = device[5]

        last_seen = device[6]

    else:

        device_id = "N/A"

        device_ip = ip_address

        device_mac = mac_address

        hostname = "N/A"

        device_status = "Unknown"

        first_seen = "N/A"

        last_seen = "N/A"


    # --------------------------------------------------------
    # File name
    # --------------------------------------------------------

    timestamp = utc_now().strftime(
        "%Y%m%d_%H%M%S"
    )

    filename = (
        f"forensic_event_{event_id}_{timestamp}.pdf"
    )

    report_path = REPORT_DIRECTORY / filename


    # ========================================================
    # DOCUMENT
    # ========================================================

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )


    # ========================================================
    # STYLES
    # ========================================================

    styles = getSampleStyleSheet()


    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=20,
        spaceAfter=8
    )


    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        fontSize=10,
        textColor=colors.grey,
        spaceAfter=20
    )


    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        spaceBefore=12,
        spaceAfter=8
    )


    normal_style = ParagraphStyle(
        "ReportNormal",
        parent=styles["Normal"],
        fontSize=9,
        leading=13
    )


    small_style = ParagraphStyle(
        "SmallText",
        parent=styles["Normal"],
        fontSize=8,
        leading=11
    )


    # ========================================================
    # STORY
    # ========================================================

    story = []


    # ========================================================
    # TITLE
    # ========================================================

    story.append(
        Paragraph(
            "WI-FI SECURITY MONITORING",
            title_style
        )
    )


    story.append(
        Paragraph(
            "FORENSIC SECURITY EVENT REPORT",
            subtitle_style
        )
    )


    # ========================================================
    # REPORT METADATA
    # ========================================================

    story.append(
        Paragraph(
            "Report Information",
            heading_style
        )
    )


    report_information = [
        ["Report Generated (EAT)", format_eat(utc_now())],
        ["Event ID", str(event_id)],
        ["Event Type", str(event_type)],
        ["Detection Time (EAT)", format_eat(detection_timestamp)],
        ["Severity", str(severity)],
        ["Status", str(status)],
        ["Classification", str(classification)]
    ]


    table = Table(
        report_information,
        colWidths=[50 * mm, 115 * mm]
    )


    table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (0, -1),
                colors.lightgrey
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            ),
            (
                "FONTNAME",
                (0, 0),
                (0, -1),
                "Helvetica-Bold"
            ),
            (
                "FONTSIZE",
                (0, 0),
                (-1, -1),
                9
            ),
            (
                "LEFTPADDING",
                (0, 0),
                (-1, -1),
                6
            ),
            (
                "RIGHTPADDING",
                (0, 0),
                (-1, -1),
                6
            ),
            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                6
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                6
            )
        ])
    )


    story.append(table)

    story.append(Spacer(1, 8))


    # ========================================================
    # DEVICE INFORMATION
    # ========================================================

    story.append(
        Paragraph(
            "1. Detected Device Information",
            heading_style
        )
    )


    device_information = [
        ["Device ID", str(device_id)],
        ["IP Address", str(device_ip)],
        ["MAC Address", str(device_mac)],
        ["Hostname", str(hostname or "N/A")],
        ["Current Status", str(device_status)],
        ["First Seen (EAT)", format_eat(first_seen)],
        ["Last Seen (EAT)", format_eat(last_seen)]
    ]


    table = Table(
        device_information,
        colWidths=[50 * mm, 115 * mm]
    )


    table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (0, -1),
                colors.lightgrey
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "FONTNAME",
                (0, 0),
                (0, -1),
                "Helvetica-Bold"
            ),
            (
                "FONTSIZE",
                (0, 0),
                (-1, -1),
                9
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            )
        ])
    )


    story.append(table)


    # ========================================================
    # ORIGINAL DETECTION
    # ========================================================

    story.append(
        Paragraph(
            "2. Original Detection Evidence",
            heading_style
        )
    )


    story.append(
        Paragraph(
            description or "No description recorded.",
            normal_style
        )
    )


    story.append(Spacer(1, 10))


    # ========================================================
    # INVESTIGATION
    # ========================================================

    story.append(
        Paragraph(
            "3. Investigation Information",
            heading_style
        )
    )


    investigation_information = [
        [
            "Investigation Started (EAT)",
            format_eat(investigated_at) if investigated_at else "Not recorded"
        ],
        [
            "Classification",
            str(classification)
        ]
    ]


    table = Table(
        investigation_information,
        colWidths=[50 * mm, 115 * mm]
    )


    table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (0, -1),
                colors.lightgrey
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "FONTNAME",
                (0, 0),
                (0, -1),
                "Helvetica-Bold"
            ),
            (
                "FONTSIZE",
                (0, 0),
                (-1, -1),
                9
            )
        ])
    )


    story.append(table)

    story.append(Spacer(1, 8))


    story.append(
        Paragraph(
            "<b>Investigation Notes</b>",
            normal_style
        )
    )


    story.append(
        Paragraph(
            investigation_notes
            or "No investigation notes recorded.",
            normal_style
        )
    )


    # ========================================================
    # OBSERVATION HISTORY
    # ========================================================

    story.append(
        Paragraph(
            "4. Device Observation History",
            heading_style
        )
    )


    if observations:

        observation_data = [
            [
                "ID",
                "IP Address",
                "MAC Address",
                "Hostname",
                "Observed At (EAT)",
                "Hostname Source"
            ]
        ]


        for observation in observations:

            observation_data.append([
                str(observation[0]),
                str(observation[1]),
                str(observation[2]),
                str(observation[3] or "N/A"),
                format_eat(observation[4]),
                str(observation[5] or "unknown")
            ])


        table = Table(
            observation_data,
            colWidths=[
                12 * mm,
                25 * mm,
                32 * mm,
                28 * mm,
                35 * mm,
                25 * mm
            ],
            repeatRows=1
        )


        table.setStyle(
            TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.lightgrey
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.black
                ),
                (
                    "FONTNAME",
                    (0, 0),
                    (-1, 0),
                    "Helvetica-Bold"
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.grey
                ),
                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    7
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                )
            ])
        )


        story.append(table)


    else:

        story.append(
            Paragraph(
                "No device observations are available.",
                normal_style
            )
        )


    # ========================================================
    # READ-ONLY METADATA CORRELATION
    # ========================================================

    story.append(
        Paragraph(
            "5. Read-only Metadata Correlation",
            heading_style
        )
    )

    metadata_correlation = metadata_correlation or {}
    findings = metadata_correlation.get("findings", [])

    scope_note = metadata_correlation.get(
        "scope_note",
        "Metadata differences are contextual observations, not proof "
        "of device identity or spoofing."
    )

    story.append(
        Paragraph(escape(str(scope_note)), normal_style)
    )

    story.append(Spacer(1, 6))

    story.append(
        Paragraph(
            f"Finding count: {len(findings)}",
            normal_style
        )
    )

    if findings:
        for finding in findings:
            story.append(Spacer(1, 8))
            story.append(
                Paragraph(
                    escape(str(finding.get("title") or "Metadata finding")),
                    normal_style
                )
            )
            story.append(
                Paragraph(
                    escape(str(finding.get("explanation") or "")),
                    small_style
                )
            )

            record_data = [[
                "Metadata Source",
                "Timestamp (EAT)",
                "IP Address",
                "MAC Address",
                "Hostname",
                "Hostname Source",
            ]]

            for record in finding.get("records", []):
                timestamp = record.get("timestamp")
                try:
                    timestamp = format_eat(timestamp) if timestamp else "N/A"
                except (TypeError, ValueError):
                    timestamp = str(timestamp or "N/A")

                record_data.append([
                    Paragraph(
                        escape(str(record.get("metadata_source") or "N/A")),
                        small_style
                    ),
                    Paragraph(escape(str(timestamp)), small_style),
                    Paragraph(escape(str(record.get("ip") or "N/A")), small_style),
                    Paragraph(escape(str(record.get("mac") or "N/A")), small_style),
                    Paragraph(escape(str(record.get("hostname") or "N/A")), small_style),
                    Paragraph(
                        escape(str(record.get("hostname_source") or "unknown")),
                        small_style
                    ),
                ])

            record_table = Table(
                record_data,
                colWidths=[
                    32 * mm, 28 * mm, 25 * mm,
                    29 * mm, 25 * mm, 25 * mm
                ],
                repeatRows=1
            )
            record_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(record_table)
    else:
        story.append(
            Paragraph(
                "No metadata correlation findings were identified "
                "within the available comparison records.",
                normal_style
            )
        )

    story.append(Spacer(1, 6))
    story.append(
        Paragraph(
            "<b>Interpretation:</b> These findings are contextual "
            "review indicators only. They do not prove spoofing or "
            "device identity and do not change event severity, "
            "authorization, detection decisions, or original evidence.",
            small_style
        )
    )

    # ========================================================
    # RESOLUTION
    # ========================================================

    story.append(
        Paragraph(
            "6. Resolution",
            heading_style
        )
    )


    resolution_information = [
        [
            "Final Status",
            str(status)
        ],
        [
            "Resolved At (EAT)",
            format_eat(resolved_at) if resolved_at else "Not resolved"
        ]
    ]


    table = Table(
        resolution_information,
        colWidths=[50 * mm, 115 * mm]
    )


    table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (0, -1),
                colors.lightgrey
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "FONTNAME",
                (0, 0),
                (0, -1),
                "Helvetica-Bold"
            ),
            (
                "FONTSIZE",
                (0, 0),
                (-1, -1),
                9
            )
        ])
    )


    story.append(table)

    story.append(Spacer(1, 8))


    story.append(
        Paragraph(
            "<b>Resolution Notes</b>",
            normal_style
        )
    )


    story.append(
        Paragraph(
            resolution_notes
            or "No resolution notes recorded.",
            normal_style
        )
    )


    # ========================================================
    # FORENSIC INTEGRITY
    # ========================================================

    story.append(
        Paragraph(
            "7. Forensic Record Integrity",
            heading_style
        )
    )


    integrity = integrity or {}

    chain_result = integrity.get("chain", {})
    database_result = integrity.get("database", {})

    chain_status = (
        "VALID" if chain_result.get("valid") else "FAILED OR NOT VERIFIED"
    )
    database_status = (
        "VALID" if database_result.get("valid") else "MISMATCH FOUND"
    )

    integrity_rows = [
        ["Verification", "Result"],
        ["SHA-256 evidence chain", chain_status],
        ["Chain records checked", str(chain_result.get("checked", "N/A"))],
        ["Database observation comparison", database_status],
        ["Observation records checked", str(database_result.get("checked", "N/A"))],
        ["Comparison scope", str(database_result.get("scope", "Not available"))],
        ["Latest chain record hash", str(integrity.get("latest_hash") or "N/A")],
    ]

    integrity_table = Table(
        integrity_rows,
        colWidths=[65 * mm, 100 * mm],
        repeatRows=1
    )

    integrity_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ])
    )

    story.append(integrity_table)
    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            "The SHA-256 chain check verifies stored record hashes and "
            "previous-hash links. The database comparison checks "
            "DEVICE_OBSERVATION evidence payloads against their corresponding "
            "device_observations rows only. These checks do not independently "
            "verify every application database table. An external anchor "
            "manifest is a separately retained reference snapshot.",
            normal_style
        )
    )

    if chain_result.get("error"):
        story.append(Paragraph(
            "Chain verification detail: " + str(chain_result["error"]),
            small_style
        ))

    mismatch_count = len(database_result.get("mismatches", []))
    if mismatch_count:
        story.append(Paragraph(
            "Database comparison mismatches: " + str(mismatch_count),
            small_style
        ))


    # ========================================================
    # RESEARCH PROTOTYPE NOTICE
    # ========================================================

    story.append(Spacer(1, 15))


    story.append(
        Paragraph(
            "<b>Research Prototype</b>",
            normal_style
        )
    )


    story.append(
        Paragraph(
            "This report was generated by the Wi-Fi Security "
            "Monitoring and Forensic Analysis research prototype.",
            small_style
        )
    )


    # ========================================================
    # BUILD PDF
    # ========================================================

    document.build(story)


    return report_path

# ============================================================
# DEVICE MANAGEMENT AUDIT PDF REPORT
# ============================================================

def generate_device_management_audit_pdf(
    records,
    search_term="",
    selected_action="",
    generated_at=None
):
    """
    Generate a read-only PDF snapshot of device-management
    audit records.

    Returns an in-memory PDF buffer.
    """

    import csv
    import hashlib
    import io
    import uuid
    from collections import Counter
    from datetime import datetime, timezone
    from xml.sax.saxutils import escape

    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate,
        Paragraph,
        Spacer,
        Table,
        TableStyle
    )

    records = list(records)
    generated_at = generated_at or datetime.now(
        timezone.utc
    ).isoformat(timespec="seconds")

    report_reference = (
        "DMA-" + uuid.uuid4().hex[:12].upper()
    )

    # Hash a canonical CSV representation of the audit snapshot.
    evidence_buffer = io.StringIO(newline="")
    writer = csv.writer(evidence_buffer)

    writer.writerow([
        "Audit ID",
        "Device ID",
        "MAC Address",
        "Action",
        "Administrator ID",
        "Administrator Username",
        "Details",
        "Timestamp (UTC)"
    ])

    for record in records:
        writer.writerow(record)

    evidence_hash = hashlib.sha256(
        evidence_buffer.getvalue().encode("utf-8")
    ).hexdigest()

    output = io.BytesIO()

    document = SimpleDocTemplate(
        output,
        pagesize=landscape(A4),
        rightMargin=12 * mm,
        leftMargin=12 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="Device Management Audit Report",
        author="Wi-Fi Security Monitoring Research Prototype",
        subject="Read-only device-management audit evidence"
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "AuditPDFTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=17,
        spaceAfter=5
    )

    subtitle_style = ParagraphStyle(
        "AuditPDFSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        fontSize=9,
        textColor=colors.grey,
        spaceAfter=14
    )

    heading_style = ParagraphStyle(
        "AuditPDFHeading",
        parent=styles["Heading2"],
        fontSize=11,
        spaceBefore=9,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        "AuditPDFBody",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        wordWrap="CJK"
    )

    cell_style = ParagraphStyle(
        "AuditPDFCell",
        parent=body_style,
        fontSize=6.5,
        leading=8
    )

    header_style = ParagraphStyle(
        "AuditPDFHeader",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white
    )

    story = []

    story.append(Paragraph(
        "DEVICE MANAGEMENT AUDIT REPORT",
        title_style
    ))

    story.append(Paragraph(
        "WI-FI SECURITY MONITORING AND FORENSIC ANALYSIS",
        subtitle_style
    ))

    story.append(Paragraph(
        "1. Report Information",
        heading_style
    ))

    metadata = [
        ["Report Reference", report_reference],
        ["Generated (EAT)", format_eat(generated_at)],
        ["Search Filter", search_term or "None"],
        ["Action Filter", selected_action or "All actions"],
        ["Total Records", str(len(records))]
    ]

    metadata_table = Table(
        [
            [
                Paragraph(escape(str(row[0])), body_style),
                Paragraph(escape(str(row[1])), body_style)
            ]
            for row in metadata
        ],
        colWidths=[48 * mm, 215 * mm]
    )

    metadata_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5)
    ]))

    story.append(metadata_table)

    story.append(Paragraph(
        "2. Audit Action Summary",
        heading_style
    ))

    action_counts = Counter(str(record[3]) for record in records)

    summary_data = [[
        Paragraph("Action", header_style),
        Paragraph("Number of Records", header_style)
    ]]

    if action_counts:
        for action, count in sorted(action_counts.items()):
            summary_data.append([
                Paragraph(escape(action), body_style),
                Paragraph(str(count), body_style)
            ])
    else:
        summary_data.append([
            Paragraph("No matching records", body_style),
            Paragraph("0", body_style)
        ])

    summary_table = Table(
        summary_data,
        colWidths=[130 * mm, 45 * mm],
        repeatRows=1
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5)
    ]))

    story.append(summary_table)

    story.append(Paragraph(
        "3. Detailed Device Management Audit Records",
        heading_style
    ))

    headers = [
        "Audit ID",
        "Device ID",
        "MAC Address",
        "Action",
        "Admin ID",
        "Administrator",
        "Details / Justification",
        "Timestamp (EAT)"
    ]

    detail_data = [[
        Paragraph(escape(header), header_style)
        for header in headers
    ]]

    for record in records:
        display_record = list(record)
        if len(display_record) >= 8:
            display_record[7] = format_eat(display_record[7])

        detail_data.append([
            Paragraph(
                escape(str(value if value is not None else "N/A")),
                cell_style
            )
            for value in display_record
        ])

    if not records:
        detail_data.append([
            Paragraph("No matching audit records.", body_style),
            "", "", "", "", "", "", ""
        ])

    detail_table = Table(
        detail_data,
        colWidths=[
            12 * mm,
            14 * mm,
            30 * mm,
            32 * mm,
            16 * mm,
            27 * mm,
            80 * mm,
            52 * mm
        ],
        repeatRows=1,
        splitByRow=1
    )

    detail_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4)
    ]))

    story.append(detail_table)

    story.append(Paragraph(
        "4. Forensic Integrity and Evidence Handling",
        heading_style
    ))

    integrity_text = (
        "The SHA-256 digest below represents the canonical CSV "
        "serialization of the audit records included in this report. "
        "It can be used to compare the same audit-record snapshot "
        "against a separately preserved copy. "
        "Displayed timestamps are converted to EAT. The evidence hash ""uses the original UTC records. ""It does not independently establish the authenticity, "
        "completeness or origin of the source database records."
    )

    story.append(Paragraph(integrity_text, body_style))
    story.append(Spacer(1, 5))

    story.append(Paragraph(
        "<b>Audit Snapshot SHA-256:</b><br/>"
        + evidence_hash,
        body_style
    ))

    story.append(Spacer(1, 8))

    limitation_text = (
        "This report is a read-only export of records returned by "
        "the system's audit query at generation time. It does not "
        "alter historical records. The report should be retained "
        "with its source evidence and handled according to the "
        "institution's evidence-preservation procedures. "
        "The system is a research prototype and this export is "
        "not a substitute for independent forensic validation."
    )

    story.append(Paragraph(
        "<b>Evidence Handling and Limitations</b><br/>"
        + limitation_text,
        body_style
    ))

    def draw_page(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(
            12 * mm,
            8 * mm,
            f"Report: {report_reference} | Research Prototype"
        )
        canvas.drawRightString(
            landscape(A4)[0] - 12 * mm,
            8 * mm,
            f"Page {doc.page}"
        )
        canvas.restoreState()

    document.build(
        story,
        onFirstPage=draw_page,
        onLaterPages=draw_page
    )

    output.seek(0)
    return output
