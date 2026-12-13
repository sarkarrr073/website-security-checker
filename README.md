# Website Security Checker

A lightweight web-based security auditing tool built with Python and Flask to inspect websites for common security configurations, open ports, and vulnerabilities, with downloadable PDF report generation.

## Features
- **Port Scanning:** Checks common open ports on a target domain or IP address.
- **Security Headers:** 
- **PDF Report Generation:** Exports scan results into a clean, downloadable PDF security report.
- **Web Interface:** Simple and responsive frontend built with HTML/CSS.

## Tech Stack
- **Backend:** Python, Flask
- **Frontend:** HTML5, CSS3
- **Libraries:** Requests, FPDF2, DNSPython, Pillow

## Installation & Setup
1. **Clone the repository:**
   ```bash
   git clone https://github.com/sarkarrr073/website-security-checker.git
   cd website-security-checker
   ```
2. **Create a virtual environment (optional):**
   ```bash
   python -m venv venv
   venv\Scripts\activate
   ```
3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
4. **Run the application:**
   ```bash
   python app.py
   ```
5. Open your browser and visit `http://127.0.0.1:5000`.

## Disclaimer
This tool is intended for **educational and authorized security testing purposes only**. Do not scan targets without explicit permission.
