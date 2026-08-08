"""IOC Extractor - a small Flask application for finding indicators of compromise."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import Flask, Response, render_template, request
from werkzeug.utils import secure_filename


BASE_DIR = Path(__file__).resolve().parent
ALLOWED_EXTENSIONS = {".txt", ".log"}
IOC_ORDER = ("IPv4", "IPv6", "URLs", "Domains", "Email addresses", "MD5", "SHA1", "SHA256")

PATTERNS = {
    "URLs": re.compile(r"\b(?:https?|ftp)://[^\s<>\"']+", re.IGNORECASE),
    "Email addresses": re.compile(
        r"(?<![\w.+-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,63}(?![\w-]|\.[A-Z0-9])",
        re.IGNORECASE,
    ),
    "Domains": re.compile(
        r"(?<![@\w.-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+"
        r"(?:[A-Z]{2,63}|XN--[A-Z0-9-]{2,59})(?![\w-]|\.[A-Z0-9])",
        re.IGNORECASE,
    ),
    "MD5": re.compile(r"(?<![A-F0-9])[A-F0-9]{32}(?![A-F0-9])", re.IGNORECASE),
    "SHA1": re.compile(r"(?<![A-F0-9])[A-F0-9]{40}(?![A-F0-9])", re.IGNORECASE),
    "SHA256": re.compile(r"(?<![A-F0-9])[A-F0-9]{64}(?![A-F0-9])", re.IGNORECASE),
}

IPV4_CANDIDATE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6_CANDIDATE = re.compile(r"(?<![\w:])(?:[0-9A-F]{0,4}:){2,7}[0-9A-F]{0,4}(?![\w:])", re.IGNORECASE)
TRAILING_URL_PUNCTUATION = ".,;:!?)]}"


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
        SECRET_KEY="development-only-no-session-data",
    )
    if test_config:
        app.config.update(test_config)

    @app.get("/")
    def index() -> str:
        return render_template("index.html", findings=None, total=0, filename=None)

    @app.post("/extract")
    def extract() -> tuple[str, int] | str:
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return _render_error("Choose a .txt or .log file to analyze."), 400

        filename = secure_filename(uploaded.filename)
        if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
            return _render_error("Unsupported file type. Upload a .txt or .log file."), 400

        raw = uploaded.read()
        if not raw:
            return _render_error("The uploaded file is empty."), 400

        text = raw.decode("utf-8", errors="replace")
        findings = extract_iocs(text)
        total = sum(len(values) for values in findings.values())
        return render_template(
            "index.html",
            findings=findings,
            findings_json=json.dumps(findings, separators=(",", ":")),
            total=total,
            filename=filename,
            error=None,
        )

    @app.post("/export")
    def export() -> Response | tuple[str, int]:
        try:
            findings = json.loads(request.form.get("findings", "{}"))
            if not isinstance(findings, dict):
                raise ValueError
            cleaned = {
                key: [str(item) for item in findings.get(key, [])]
                for key in IOC_ORDER
                if isinstance(findings.get(key, []), list)
            }
        except (json.JSONDecodeError, TypeError, ValueError):
            return "Invalid export data.", 400

        payload = {
            "generated_at": datetime.now(UTC).isoformat(),
            "total": sum(len(values) for values in cleaned.values()),
            "findings": cleaned,
        }
        response = Response(json.dumps(payload, indent=2), mimetype="application/json")
        response.headers["Content-Disposition"] = "attachment; filename=ioc-findings.json"
        return response

    @app.errorhandler(413)
    def too_large(_error: Exception) -> tuple[str, int]:
        return _render_error("That file is too large. The maximum upload size is 5 MB."), 413

    def _render_error(message: str) -> str:
        return render_template("index.html", findings=None, total=0, filename=None, error=message)

    return app


def _validated_ips(candidates: Iterable[str], version: int) -> list[str]:
    values: set[str] = set()
    for candidate in candidates:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == version:
            values.add(str(address))
    return sorted(values, key=lambda value: int(ipaddress.ip_address(value)))


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract, normalize, de-duplicate, and group supported IOC types."""
    findings: dict[str, list[str]] = {key: [] for key in IOC_ORDER}

    findings["IPv4"] = _validated_ips(IPV4_CANDIDATE.findall(text), 4)
    findings["IPv6"] = _validated_ips(IPV6_CANDIDATE.findall(text), 6)

    urls = {match.rstrip(TRAILING_URL_PUNCTUATION) for match in PATTERNS["URLs"].findall(text)}
    findings["URLs"] = sorted(filter(None, urls), key=str.casefold)

    for category in ("Domains", "Email addresses"):
        values = {match.lower() for match in PATTERNS[category].findall(text)}
        findings[category] = sorted(values)

    for category in ("MD5", "SHA1", "SHA256"):
        findings[category] = sorted({match.lower() for match in PATTERNS[category].findall(text)})

    return findings


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
