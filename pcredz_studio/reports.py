# ============================================================================
# PCredz Studio
# Report/export helpers
#
# Copyright (c) Ayman Elbanhawy - SoftwareMile.com
# Code updates and packaging work for the public GitHub edition.
# ============================================================================

"""Export findings and extracted credentials into analyst-friendly file formats."""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path

from .models import Credential, Finding

HEADERS = ["timestamp", "source", "destination", "protocol", "port", "event_type", "severity", "evidence"]
APP_TITLE = "PCredz Studio"
REPO_URL = "https://github.com/Ayman-Elbanhawy/PCredzStudio"
SUPPORT_EMAIL = "Github@Softwaremile.com"


def export_csv(path: Path, findings: list[Finding]) -> None:
    """Write the current finding set to CSV for spreadsheet or SIEM ingest."""

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=HEADERS)
        writer.writeheader()
        writer.writerows(item.to_dict() for item in findings)


def export_json(path: Path, findings: list[Finding]) -> None:
    """Write the current finding set to JSON for automation or API ingestion."""

    path.write_text(json.dumps([item.to_dict() for item in findings], indent=2), encoding="utf-8")


def export_html(path: Path, findings: list[Finding], notes: str = "") -> None:
    """Write a polished HTML summary for the current filtered finding set."""

    rows = "\n".join(
        "<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in item.to_dict().values()) + "</tr>"
        for item in findings
    )
    path.write_text(
        f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>{APP_TITLE} Incident Summary</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; margin: 32px; color: #172033; background: #f4f7fb; }}
    main {{ max-width: 1280px; margin: 0 auto; }}
    h1, h2 {{ color: #16324f; }}
    .meta {{ margin-bottom: 18px; color: #4d5d75; }}
    table {{ border-collapse: collapse; width: 100%; background: #ffffff; }}
    th, td {{ border: 1px solid #c7cfdd; padding: 6px 8px; font-size: 13px; vertical-align: top; }}
    th {{ background: #e8eef7; text-align: left; }}
    .note {{ white-space: pre-wrap; background: #ffffff; border: 1px solid #d8dee8; padding: 12px; border-radius: 8px; }}
  </style>
</head>
<body>
  <main>
    <h1>{APP_TITLE} Incident Summary</h1>
    <p class="meta">Repository: <a href="{REPO_URL}">{REPO_URL}</a><br>Support: <a href="mailto:{SUPPORT_EMAIL}">{SUPPORT_EMAIL}</a></p>
    <h2>Analyst Notes</h2>
    <div class="note">{html.escape(notes)}</div>
    <h2>Findings</h2>
    <table>
      <thead><tr>{''.join(f'<th>{header}</th>' for header in HEADERS)}</tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </main>
</body>
</html>
""",
        encoding="utf-8",
    )


def export_credentials_csv(path: Path, credentials: list[Credential]) -> None:
    """Write full extracted credentials to CSV.

    This export is intentionally sensitive and should be handled like evidence.
    """

    headers = ["timestamp", "source", "destination", "protocol", "port", "cred_type", "username", "password", "extra"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers)
        writer.writeheader()
        writer.writerows(cred.to_dict() for cred in credentials)


def export_credentials_json(path: Path, credentials: list[Credential]) -> None:
    """Write full extracted credentials to JSON for downstream automation."""

    path.write_text(json.dumps([cred.to_dict() for cred in credentials], indent=2), encoding="utf-8")


def export_credentials_html(path: Path, credentials: list[Credential], notes: str = "") -> None:
    """Write a polished HTML evidence report containing the credential dataset."""

    rows = "\n".join(
        "<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in cred.to_dict().values()) + "</tr>"
        for cred in credentials
    )
    path.write_text(
        f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>{APP_TITLE} Extracted Credentials</title>
  <style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 32px; background: #121926; color: #d9e6ff; }}
    main {{ max-width: 1280px; margin: 0 auto; }}
    h1, h2 {{ color: #8fc7ff; }}
    a {{ color: #6ad7e5; }}
    table {{ border-collapse: collapse; width: 100%; background: #1d2738; }}
    th, td {{ border: 1px solid #314057; padding: 8px 12px; text-align: left; vertical-align: top; }}
    th {{ background: #263349; color: #8fc7ff; }}
    .note {{ background: #1d2738; border: 1px solid #446587; padding: 16px; margin: 20px 0; border-radius: 8px; white-space: pre-wrap; }}
    .warning {{ color: #ff8f8f; font-weight: bold; }}
  </style>
</head>
<body>
  <main>
    <h1>{APP_TITLE} Extracted Credentials</h1>
    <p><a href="{REPO_URL}">{REPO_URL}</a><br>Support: <a href="mailto:{SUPPORT_EMAIL}">{SUPPORT_EMAIL}</a></p>
    <p class="warning">WARNING: This file contains plaintext passwords, hashes, tokens, SNMP strings, and possibly card data. Store it securely.</p>
    <h2>Session Notes</h2>
    <div class="note">{html.escape(notes)}</div>
    <h2>Extracted Credentials ({len(credentials)})</h2>
    <table>
      <thead><tr>
        <th>Timestamp</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Port</th>
        <th>Type</th><th>Username</th><th>Password/Credential</th><th>Extra</th>
      </tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </main>
</body>
</html>
""",
        encoding="utf-8",
    )
