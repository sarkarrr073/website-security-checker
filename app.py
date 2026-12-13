import io
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests
from flask import Flask, jsonify, render_template, request, send_file
from fpdf import FPDF

app = Flask(__name__)

COMMON_PORTS = {
    80: "HTTP",
    443: "HTTPS",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    3306: "MySQL",
}


def normalize_url(raw_url: str) -> str:
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    return raw_url


def check_ssl_info(hostname: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                issuer = dict(x[0] for x in cert.get("issuer", []))
                expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                days_left = (expiry_dt - datetime.now(timezone.utc)).days
                return {
                    "valid": True,
                    "issuer": issuer.get("organizationName") or issuer.get("commonName") or "Unknown",
                    "expires_on": expiry_dt.strftime("%Y-%m-%d"),
                    "days_left": days_left,
                }
    except Exception as e:
        return {
            "valid": False,
            "issuer": "N/A",
            "expires_on": "N/A",
            "days_left": None,
            "error": str(e),
        }


def check_dns_records(hostname: str) -> dict:
    records = {}
    for rtype in ["A", "MX", "NS", "TXT"]:
        try:
            answers = dns.resolver.resolve(hostname, rtype, lifetime=4)
            records[rtype] = [r.to_text().strip('"') for r in answers]
        except Exception:
            records[rtype] = []
    return records


def check_common_ports(hostname: str) -> list:
    results = []
    for port, service in COMMON_PORTS.items():
        status = "Closed"
        try:
            with socket.create_connection((hostname, port), timeout=0.5):
                status = "Open"
        except Exception:
            status = "Closed"
        results.append({"port": port, "service": service, "status": status})
    return results


def analyze_website(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Invalid website URL")

    ports_data = check_common_ports(hostname)

    result = {
        "target_url": url,
        "hostname": hostname,
        "https_enabled": False,
        "status_code": None,
        "server": "Unknown",
        "ssl": check_ssl_info(hostname),
        "dns": check_dns_records(hostname),
        "ports": ports_data,
        "headers": {},
        "missing_headers": [],
        "score": 0,
        "grade": "F",
        "recommendations": [],
    }

    important_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]

    try:
        resp = requests.get(
            url,
            timeout=6,
            allow_redirects=True,
            headers={"User-Agent": "SecChecker/1.0"},
        )
        result["status_code"] = resp.status_code
        result["https_enabled"] = resp.url.startswith("https://")
        result["server"] = resp.headers.get("Server", "Hidden / Not disclosed")

        for h in important_headers:
            val = resp.headers.get(h)
            result["headers"][h] = val if val else "Missing"
            if not val:
                result["missing_headers"].append(h)
    except requests.RequestException as e:
        result["error"] = f"HTTP request failed: {str(e)}"

    risky_open = [
        p["port"] for p in ports_data if p["status"] == "Open" and p["port"] in (21, 22, 25, 3306)
    ]
    for rp in risky_open:
        result["recommendations"].append(
            f"Port {rp} is open; restrict public access if not required."
        )

    score = 0
    if result["https_enabled"]:
        score += 25
    else:
        result["recommendations"].append("Enable HTTPS and redirect all HTTP traffic to HTTPS.")

    if result["ssl"]["valid"] and (
        result["ssl"]["days_left"] is None or result["ssl"]["days_left"] > 0
    ):
        score += 20
        if result["ssl"]["days_left"] is not None and result["ssl"]["days_left"] < 15:
            result["recommendations"].append("SSL certificate is expiring soon; renew it promptly.")
    else:
        result["recommendations"].append("Install a valid, trusted SSL/TLS certificate.")

    if result["dns"].get("A"):
        score += 10
    if result["dns"].get("MX") or result["dns"].get("TXT"):
        score += 5

    present_count = len(important_headers) - len(result["missing_headers"])
    score += round((present_count / len(important_headers)) * 40)

    for mh in result["missing_headers"]:
        result["recommendations"].append(f"Configure the '{mh}' security header.")

    score -= len(risky_open) * 5
    result["score"] = min(100, max(0, score))

    if result["score"] >= 85:
        result["grade"] = "A"
    elif result["score"] >= 70:
        result["grade"] = "B"
    elif result["score"] >= 50:
        result["grade"] = "C"
    elif result["score"] >= 35:
        result["grade"] = "D"
    else:
        result["grade"] = "F"

    return result


def safe_latin1(text: object) -> str:
    s = str(text if text is not None else "")
    return s.encode("latin-1", errors="replace").decode("latin-1")


def write_wrapped(pdf: FPDF, text: str, h: float = 6) -> None:
    eff_w = pdf.w - pdf.l_margin - pdf.r_margin
    pdf.set_x(pdf.l_margin)
    try:
        pdf.multi_cell(eff_w, h, safe_latin1(text), new_x="LMARGIN", new_y="NEXT", wrap="CHAR")
    except TypeError:
        chunked = " ".join(
            part[i : i + 60]
            for part in safe_latin1(text).split(" ")
            for i in range(0, len(part) or 1, 60)
        )
        pdf.multi_cell(eff_w, h, chunked, new_x="LMARGIN", new_y="NEXT")


def build_pdf_bytes(data: dict) -> bytes:
    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)
    eff_w = pdf.w - pdf.l_margin - pdf.r_margin

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(eff_w, 10, safe_latin1("Website Security Assessment Report"), new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 10)
    write_wrapped(pdf, f"Generated At (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}")
    write_wrapped(pdf, f"Target URL: {data.get('target_url')}")
    write_wrapped(pdf, f"Hostname: {data.get('hostname')}")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    write_wrapped(pdf, f"Overall Security Score: {data.get('score')}/100 (Grade: {data.get('grade')})", h=8)
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 11)
    write_wrapped(pdf, "1. HTTPS & SSL Certificate", h=7)
    pdf.set_font("Helvetica", "", 10)
    ssl_info = data.get("ssl", {})
    write_wrapped(pdf, f"HTTPS Enabled: {data.get('https_enabled')} | Status Code: {data.get('status_code')}")
    write_wrapped(pdf, f"Server Header: {data.get('server')}")
    write_wrapped(
        pdf,
        f"SSL Valid: {ssl_info.get('valid')} | Issuer: {ssl_info.get('issuer')} | Expires: {ssl_info.get('expires_on')}",
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    write_wrapped(pdf, "2. DNS Records", h=7)
    pdf.set_font("Helvetica", "", 10)
    for rtype, vals in data.get("dns", {}).items():
        line = ", ".join(vals[:3]) if vals else "None found"
        write_wrapped(pdf, f"{rtype}: {line}")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    write_wrapped(pdf, "3. Common Ports Scan", h=7)
    pdf.set_font("Helvetica", "", 10)
    ports_list = data.get("ports", [])
    if ports_list:
        ports_line = ", ".join(f"{p['port']} ({p['service']}): {p['status']}" for p in ports_list)
        write_wrapped(pdf, ports_line)
    else:
        write_wrapped(pdf, "No port scan data available.")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    write_wrapped(pdf, "4. Security Headers", h=7)
    pdf.set_font("Helvetica", "", 10)
    for h, val in data.get("headers", {}).items():
        write_wrapped(pdf, f"{h}: {val}")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 11)
    write_wrapped(pdf, "5. Recommendations", h=7)
    pdf.set_font("Helvetica", "", 10)
    recs = data.get("recommendations") or ["Good baseline security posture. Keep software updated."]
    for rec in recs:
        write_wrapped(pdf, f"- {rec}")

    out = pdf.output()
    return bytes(out) if isinstance(out, (bytearray, bytes)) else out.encode("latin-1")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    body = request.get_json(silent=True) or {}
    raw_url = str(body.get("url", "")).strip()
    if not raw_url:
        return jsonify({"error": "Please enter a website URL."}), 400
    try:
        report = analyze_website(raw_url)
        return jsonify(report)
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/report/pdf", methods=["GET", "POST"])
def download_pdf():
    if request.method == "GET":
        raw_url = str(request.args.get("url", "")).strip()
    else:
        body = request.get_json(silent=True) or {}
        raw_url = str(body.get("url", "")).strip()

    if not raw_url:
        raw_url = "google.com"

    try:
        report = analyze_website(raw_url)
        pdf_bytes = build_pdf_bytes(report)
        filename = f"security-report-{report['hostname']}.pdf"
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=filename,
        )
    except Exception as e:
        return jsonify({"error": f"PDF generation failed: {str(e)}"}), 400


if __name__ == "__main__":
    app.run(debug=True, port=5000)