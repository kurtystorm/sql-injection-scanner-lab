SQL Injection Scanner (Educational Lab Tool)

A lightweight Python-based SQL Injection detection tool designed for educational purposes and authorized security testing in controlled lab environments.

⚠ Disclaimer

This tool is strictly for:

Educational purposes

Authorized security testing

Local lab environments (e.g., DVWA)

Do not use against systems without explicit permission.

Features

Automatic form detection

GET & POST request testing

SQL error-based vulnerability detection

Custom payload injection

Logging of scan results

Clean and modular structure

Technologies Used

Python 3

requests

BeautifulSoup

Installation
git clone https://github.com/yourusername/sql-injection-scanner-lab.git
cd sql-injection-scanner-lab
pip install -r requirements.txt

Usage
python scanner.py


Enter a local lab URL when prompted.

Example:

http://localhost/dvwa/vulnerabilities/sqli/

How It Works

Detects all forms on a target page

Extracts form inputs

Injects SQL payloads

Submits requests

Scans response for database error patterns

Logs potential vulnerabilities

Future Improvements

Multi-threaded scanning

CLI arguments support

Rate limiting

JSON report export

Automated crawling

Author

Ngong Kurt Ty
Cybersecurity & Software Engineering Student
