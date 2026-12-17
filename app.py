
from flask import Flask, render_template, request, Response, send_file
import socket
import ipaddress
import sqlite3
import json
import csv
import io
from datetime import datetime

from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)

app = Flask(__name__)

DATABASE = "netguard.db"


# ---------------- DATABASE ----------------

def get_db_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    connection = get_db_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            start_port INTEGER,
            end_port INTEGER,
            total_scanned INTEGER,
            open_ports INTEGER,
            scan_date TEXT,
            results TEXT
        )
    """)

    connection.commit()
    connection.close()


# ---------------- PORT SCANNER ----------------

def scan_ports(target, start_port, end_port):

    try:
        ip = ipaddress.ip_address(target)

        if ip.version != 4:
            raise ValueError("Only IPv4 addresses are supported.")

        if not (ip.is_private or ip.is_loopback):
            raise ValueError(
                "Only private or localhost IPv4 addresses are allowed."
            )

    except ValueError:
        raise ValueError(
            "Enter a valid private or localhost IPv4 address."
        )

    results = []

    high_risk_ports = [21, 23, 445, 3389]
    medium_risk_ports = [80, 8080, 3306, 5432]

    for port in range(start_port, end_port + 1):

        result = {
            "port": port,
            "status": "Closed",
            "service": "Unknown",
            "risk": "None",
            "recommendation": "No action required for a closed port."
        }

        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.settimeout(0.5)

            connection_result = client.connect_ex((target, port))
            client.close()

            if connection_result == 0:

                result["status"] = "Open"

                try:
                    result["service"] = socket.getservbyport(port)
                except OSError:
                    result["service"] = "Unknown"

                if port in high_risk_ports:
                    result["risk"] = "High"
                    result["recommendation"] = (
                        "Review whether this service is necessary. "
                        "Restrict access and use secure configurations."
                    )

                elif port in medium_risk_ports:
                    result["risk"] = "Medium"
                    result["recommendation"] = (
                        "Verify that the service is required and "
                        "restrict access to trusted systems."
                    )

                else:
                    result["risk"] = "Low"
                    result["recommendation"] = (
                        "Review the service and ensure it is properly secured."
                    )

        except socket.error:
            result["status"] = "Error"
            result["recommendation"] = (
                "Unable to complete the connection check."
            )

        results.append(result)

    return results


# ---------------- SAVE SCAN ----------------

def save_scan(target, start_port, end_port, results):

    connection = get_db_connection()

    open_ports = sum(
        1 for item in results if item["status"] == "Open"
    )

    scan_date = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    connection.execute("""
        INSERT INTO scans
        (target, start_port, end_port, total_scanned,
         open_ports, scan_date, results)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        target,
        start_port,
        end_port,
        len(results),
        open_ports,
        scan_date,
        json.dumps(results)
    ))

    connection.commit()
    connection.close()


# ---------------- HOME / SCAN PAGE ----------------

@app.route("/", methods=["GET", "POST"])
def home():

    results = []
    message = None

    high_count = 0
    medium_count = 0
    low_count = 0

    if request.method == "POST":

        target = request.form.get("target", "").strip()

        try:
            start_port = int(request.form.get("start_port", ""))
            end_port = int(request.form.get("end_port", ""))

            if not (1 <= start_port <= end_port <= 65535):
                raise ValueError(
                    "Enter a valid port range between 1 and 65535."
                )

            results = scan_ports(target, start_port, end_port)

            save_scan(target, start_port, end_port, results)

            high_count = sum(
                1 for item in results
                if item["status"] == "Open"
                and item["risk"] == "High"
            )

            medium_count = sum(
                1 for item in results
                if item["status"] == "Open"
                and item["risk"] == "Medium"
            )

            low_count = sum(
                1 for item in results
                if item["status"] == "Open"
                and item["risk"] == "Low"
            )

        except ValueError as error:
            message = str(error)

    return render_template(
        "index.html",
        results=results,
        message=message,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count
    )


# ---------------- SCAN HISTORY ----------------

@app.route("/history")
def history():

    connection = get_db_connection()

    scans = connection.execute(
        "SELECT * FROM scans ORDER BY id DESC"
    ).fetchall()

    connection.close()

    return render_template(
        "history.html",
        scans=scans,
        selected_scan=None
    )


# ---------------- INDIVIDUAL SCAN DETAILS ----------------

@app.route("/history/<int:scan_id>")
def view_scan(scan_id):

    connection = get_db_connection()

    scans = connection.execute(
        "SELECT * FROM scans ORDER BY id DESC"
    ).fetchall()

    selected_scan = connection.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    ).fetchone()

    connection.close()

    if selected_scan is None:
        return "Scan not found", 404

    selected_scan = dict(selected_scan)
    selected_scan["results"] = json.loads(
        selected_scan["results"]
    )

    return render_template(
        "history.html",
        scans=scans,
        selected_scan=selected_scan
    )


# ---------------- CSV EXPORT ----------------

@app.route("/export/<int:scan_id>")
def export_scan(scan_id):

    connection = get_db_connection()

    scan = connection.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    ).fetchone()

    connection.close()

    if scan is None:
        return "Scan not found", 404

    results = json.loads(scan["results"])

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Port",
        "Status",
        "Service",
        "Risk",
        "Recommendation"
    ])

    for item in results:
        writer.writerow([
            item["port"],
            item["status"],
            item["service"],
            item["risk"],
            item["recommendation"]
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            f"attachment; filename=NetGuard_Scan_{scan_id}.csv"
        }
    )


# ---------------- PDF EXPORT ----------------

@app.route("/export-pdf/<int:scan_id>")
def export_pdf(scan_id):

    connection = get_db_connection()

    scan = connection.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    ).fetchone()

    connection.close()

    if scan is None:
        return "Scan not found", 404

    results = json.loads(scan["results"])

    high_count = sum(
        1 for item in results
        if item["status"] == "Open" and item["risk"] == "High"
    )

    medium_count = sum(
        1 for item in results
        if item["status"] == "Open" and item["risk"] == "Medium"
    )

    low_count = sum(
        1 for item in results
        if item["status"] == "Open" and item["risk"] == "Low"
    )

    buffer = io.BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=15,
        leftMargin=15,
        topMargin=25,
        bottomMargin=25
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#172554"),
        fontSize=20,
        spaceAfter=15
    )

    normal_style = styles["Normal"]

    cell_style = ParagraphStyle(
        "TableCell",
        parent=normal_style,
        fontSize=7,
        leading=9,
        wordWrap="CJK"
    )

    header_style = ParagraphStyle(
        "TableHeader",
        parent=cell_style,
        textColor=colors.white,
        fontName="Helvetica-Bold"
    )

    story = []

    story.append(Paragraph("NetGuard - Network Scan Report", title_style))

    story.append(Paragraph(
        f"<b>Target IP:</b> {escape(str(scan['target']))}",
        normal_style
    ))

    story.append(Paragraph(
        f"<b>Scan Date:</b> {escape(str(scan['scan_date']))}",
        normal_style
    ))

    story.append(Paragraph(
        f"<b>Port Range:</b> {scan['start_port']} - {scan['end_port']}",
        normal_style
    ))

    story.append(Spacer(1, 10))

    story.append(Paragraph("<b>Scan Summary</b>", styles["Heading2"]))

    story.append(Paragraph(
        f"Total Ports Scanned: {scan['total_scanned']}",
        normal_style
    ))

    story.append(Paragraph(
        f"Open Ports: {scan['open_ports']}",
        normal_style
    ))

    story.append(Paragraph(
        f"High Risk Indicators: {high_count}",
        normal_style
    ))

    story.append(Paragraph(
        f"Medium Risk Indicators: {medium_count}",
        normal_style
    ))

    story.append(Paragraph(
        f"Low Risk Indicators: {low_count}",
        normal_style
    ))

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "<b>Detailed Port Analysis</b>",
        styles["Heading2"]
    ))

    table_data = [[
        Paragraph("Port", header_style),
        Paragraph("Status", header_style),
        Paragraph("Service", header_style),
        Paragraph("Risk", header_style),
        Paragraph("Recommendation", header_style)
    ]]

    for item in results:

        table_data.append([
            Paragraph(escape(str(item["port"])), cell_style),
            Paragraph(escape(str(item["status"])), cell_style),
            Paragraph(escape(str(item["service"])), cell_style),
            Paragraph(escape(str(item["risk"])), cell_style),
            Paragraph(
                escape(str(item["recommendation"])),
                cell_style
            )
        ])

    report_table = Table(
        table_data,
        colWidths=[45, 65, 90, 65, 450],
        repeatRows=1
    )

    report_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#EFF3F8")
        ]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
    ]))

    story.append(report_table)

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "<b>Disclaimer:</b> Risk levels are preliminary educational "
        "indicators based on port numbers. An open port does not "
        "automatically indicate a vulnerability. Further assessment "
        "is required to confirm security issues.",
        normal_style
    ))

    document.build(story)

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name=f"NetGuard_Scan_{scan_id}.pdf",
        mimetype="application/pdf"
    )


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
