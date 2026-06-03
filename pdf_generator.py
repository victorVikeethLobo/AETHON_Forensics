from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from datetime import datetime, timezone
from reportlab.lib import colors
import matplotlib.pyplot as plt
import tempfile
import os
from collections import Counter
import hashlib
from backend.ledger import add_ledger_entry


def draw_table(c, x, y, col_widths, row_height, headers, rows):
    """
    Draws a bordered table with grey header (for forensic reports)
    Returns the new y position after the table
    """

    total_width = sum(col_widths)

    # Header background
    c.setFillColor(colors.lightgrey)
    c.rect(x, y - row_height, total_width, row_height, fill=1)

    # Header text
    c.setFillColor(colors.black)
    c.setFont("Helvetica-Bold", 9)

    cx = x
    for i, h in enumerate(headers):
        c.drawString(cx + 5, y - 12, h)
        cx += col_widths[i]

    # Header borders
    cx = x
    for w in col_widths:
        c.rect(cx, y - row_height, w, row_height, fill=0)
        cx += w

    y -= row_height
    c.setFont("Helvetica", 9)

    # Table rows
    for row in rows:
        cx = x
        for i, cell in enumerate(row):
            c.rect(cx, y - row_height, col_widths[i], row_height, fill=0)
            c.drawString(cx + 5, y - 12, str(cell))
            cx += col_widths[i]
        y -= row_height

    return y - 12
BOTTOM_MARGIN = 60

def generate_forensic_pdf(
    case_id,
    investigator,
    prediction,
    confidence,
    source_ip,
    ports,
    services,
    suspicious_paths,
    failed_ssh,
    mitre_rows,
    cve_rows,
    ledger_rows,
):
    tmp_pdf = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
    pdf_path = tmp_pdf.name

    c = canvas.Canvas(pdf_path, pagesize=A4)
    width, height = A4
    y = height - 50

    # ==========================
    # HEADER
    # ==========================
    c.setFont("Helvetica-Bold", 14)
    c.drawCentredString(width / 2, y, "AETHON FORENSICS – FORENSIC ANALYSIS REPORT")
    y -= 30

    c.setFont("Helvetica", 9)
    c.drawString(40, y, f"Case ID: {case_id}")
    c.drawRightString(width - 40, y, f"Investigator: {investigator}")
    y -= 14
    c.drawString(40, y, f"Generated At: {datetime.now(timezone.utc).isoformat()} UTC")
    y -= 30

    # ==========================
    # 1. FINDINGS SUMMARY
    # ==========================
    c.setFont("Helvetica-Bold", 11)
    c.drawString(40, y, "1. Findings Summary")
    y -= 16

    c.setFont("Helvetica", 9)
    c.drawString(50, y, f"ML Classification Result: {prediction}")
    y -= 12
    c.drawString(50, y, f"Confidence Score: {confidence}%")
    y -= 22

    # ==========================
    # 2. EVIDENCE OBSERVATIONS (TABLE)
    # ==========================
    c.setFont("Helvetica-Bold", 11)
    c.drawString(40, y, "2. Evidence Observations (Structured)")
    y -= 16

    evidence_rows = [
        ["Source IP", source_ip],
        ["Ports Scanned", ", ".join(map(str, ports))],
        ["Services", ", ".join(services)],
        ["Suspicious Paths", suspicious_paths],
        ["Failed SSH Attempts", failed_ssh],
    ]

    y = draw_table(
        c,
        x=40,
        y=y,
        col_widths=[180, 260],
        row_height=16,
        headers=["Indicator", "Observed Value"],
        rows=evidence_rows,
    )

    # ==========================
    # 3. GRAPHICAL EVIDENCE
    # ==========================
    c.setFont("Helvetica-Bold", 11)
    c.drawString(40, y, "3. Graphical Evidence")
    y -= 16

    port_counts = Counter(ports)
    labels = list(map(str, port_counts.keys()))
    values = list(port_counts.values())

    plt.figure(figsize=(4.5, 2.5))
    plt.bar(labels, values, color="#4C72B0")
    plt.title("Port Scan Frequency", fontsize=9)
    plt.xlabel("Port", fontsize=8)
    plt.ylabel("Frequency", fontsize=8)
    plt.grid(axis="y", linestyle="--", alpha=0.5)
    plt.tight_layout()

    img_path = tempfile.NamedTemporaryFile(delete=False, suffix=".png").name
    plt.savefig(img_path, dpi=200)
    plt.close()

    c.drawImage(img_path, 60, y - 160, width=320, height=150)
    y -= 190
    os.remove(img_path)

    # ==========================
    # 4. MITRE ATT&CK (TABLE)
    # ==========================
    c.setFont("Helvetica-Bold", 11)
    c.drawString(40, y, "4. MITRE ATT&CK Alignment")
    y -= 16

    y = draw_table(
        c,
        x=40,
        y=y,
        col_widths=[80, 160, 200],
        row_height=16,
        headers=["Technique ID", "Name", "Evidence"],
        rows=mitre_rows,
    )

    # ==========================
    # 5. VULNERABILITY CORRELATION (TABLE)
    # ==========================
    c.setFont("Helvetica-Bold", 11)
    c.drawString(40, y, "5. Vulnerability Correlation")
    y -= 16

    y = draw_table(
        c,
        x=40,
        y=y,
        col_widths=[140, 200, 100],
        row_height=16,
        headers=["Service", "CVE", "Severity"],
        rows=cve_rows,
    )

    # ==========================
    # 6. LEGAL INTERPRETATION
    # ==========================
    # ==========================
# 6. LEGAL INTERPRETATION (NEW PAGE)
# ==========================
    c.showPage()
    y = height - 50

# Redraw report header on new page
   

# Section title
    c.setFont("Helvetica-Bold", 11)
    c.drawString(40, y, "6. Legal Interpretation (Expert Opinion)")
    y -= 16


    c.setFont("Helvetica", 9)
    text = c.beginText(50, y)
    text.textLine(
        "Based on the observed evidence, the activity demonstrates deliberate automated reconnaissance behavior."
    )
    text.textLine(
        "High-frequency probing, enumeration of administrative endpoints, and authentication failures collectively indicate"
    )
    text.textLine("intent to map system access points.")
    c.drawText(text)
    y -= 40

    # ==========================
    # 7. EVIDENCE INTEGRITY LEDGER (TABLE)
    # ==========================
    required_height = (len(ledger_rows) + 2) * 16 + 30

    if y - required_height < BOTTOM_MARGIN:
      c.showPage()
      y = height - 50
    c.setFont("Helvetica-Bold", 14)
    c.drawString(40, y, "7. Evidence Integrity Ledger (SHA-256)")
    y -= 16

    y = draw_table(
        c,
        x=40,
        y=y,
        col_widths=[40, 120, 120, 160],
        row_height=16,
        headers=["Block", "Timestamp", "Evidence", "Hash"],
        rows=ledger_rows,
    )

    # ==========================
    # FOOTER
    # ==========================
    c.setFont("Helvetica-Oblique", 8)
    c.drawCentredString(
        width / 2,
        45,
        "This report represents an AI-assisted forensic analysis intended to support investigation and legal review.",
    )

    c.showPage()
    c.save()

    with open(pdf_path, "rb") as f:
     pdf_hash = hashlib.sha256(f.read()).hexdigest()

    add_ledger_entry("Final Report PDF", pdf_hash)

    return pdf_path