"""TLS/certificate and DNS snapshot audits from supplied data only."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from .findings import Finding


def _san_names(raw: object) -> list[str]:
    """Return certificate SAN entries as normalised names.

    SANs arrive either as a JSON list or as comma/space separated
    text, sometimes with "DNS:" prefixes; each entry is one name,
    never a substring of another.
    """
    if isinstance(raw, list):
        items = [str(item) for item in raw]
    else:
        items = re.split(r"[,\s]+", str(raw or ""))
    names = []
    for item in items:
        name = item.strip().strip("[]'\"").lower()
        if name.startswith("dns:"):
            name = name[4:]
        name = name.rstrip(".")
        if name:
            names.append(name)
    return names


def _hostname_covered(hostname: str, sans: list[str]) -> bool:
    """Check whole-name SAN coverage, with single-label wildcards."""
    host = hostname.strip().lower().rstrip(".")
    if ":" in host:
        host = host.split(":", 1)[0]
    for san in sans:
        if san == host:
            return True
        if san.startswith("*."):
            suffix = san[1:]
            if host.endswith(suffix):
                label = host[: -len(suffix)]
                if label and "." not in label:
                    return True
    return False


def audit_tls_snapshot(text: str) -> list[Finding]:
    """Audit a supplied certificate summary (JSON or key: value text)."""
    findings: list[Finding] = []
    data: dict = {}
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            data = {str(k).lower(): v for k, v in parsed.items()}
    except json.JSONDecodeError:
        for line in text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                data[key.strip().lower()] = value.strip()
    protocols = str(data.get("protocols", "")).lower()
    for weak in ("sslv3", "tls1.0", "tls 1.0", "tls1.1", "tls 1.1"):
        if weak in protocols:
            findings.append(
                Finding(
                    "tls",
                    f"Weak protocol enabled: {weak}",
                    "medium",
                    f"protocols include {weak}",
                    "Disable SSLv3/TLS 1.0/TLS 1.1; require TLS 1.2+.",
                )
            )
            break
    expiry = data.get("not_after") or data.get("expiry") or data.get("expires")
    if expiry:
        try:
            expiry_dt = datetime.fromisoformat(str(expiry).replace("Z", "+00:00"))
            if expiry_dt.tzinfo is None:
                expiry_dt = expiry_dt.replace(tzinfo=timezone.utc)
            days = (expiry_dt - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(
                    Finding(
                        "tls",
                        "Certificate expired",
                        "high",
                        f"not_after={expiry}",
                        "Renew the certificate immediately.",
                    )
                )
            elif days < 30:
                findings.append(
                    Finding(
                        "tls",
                        "Certificate expires soon",
                        "medium",
                        f"expires in {days} days",
                        "Renew the certificate before expiry and automate renewal.",
                    )
                )
        except ValueError:
            findings.append(
                Finding(
                    "tls",
                    "Certificate expiry could not be parsed",
                    "info",
                    f"expiry={expiry}",
                    "Provide expiry in ISO-8601 format for automated checks.",
                )
            )
    hostname = str(data.get("hostname", ""))
    sans = _san_names(data.get("sans") or data.get("subject_alt_names"))
    if hostname and sans and not _hostname_covered(hostname, sans):
        findings.append(
            Finding(
                "tls",
                "Hostname not covered by certificate SANs",
                "high",
                f"hostname {hostname} not in SANs",
                "Issue a certificate covering every served hostname.",
            )
        )
    if str(data.get("self_signed", "")).lower() in ("true", "yes", "1"):
        findings.append(
            Finding(
                "tls",
                "Self-signed certificate",
                "medium",
                "self_signed=true",
                "Use a publicly trusted CA certificate for production.",
            )
        )
    return findings


def _spf_permissive_finding(line: str) -> Finding | None:
    """Flag an SPF record whose "all" mechanism authorises anyone.

    Mechanisms are whole space-separated tokens judged left
    to right, so the first "all" decides: "+" (including a
    bare "all", which defaults to "+") passes every sender
    and "?" stays neutral, while "-" and "~" restrict. An
    "all" inside another mechanism's domain, such as
    include:all.example.test, is not the all mechanism.
    """
    match = re.search(r"v=spf1\b", line, re.IGNORECASE)
    if not match:
        return None
    record = line[match.start() :].replace('"', " ").strip()
    for token in record.split():
        qualifier = token[0] if token[:1] in "+-~?" else "+"
        mechanism = re.split(r"[:/=]", token[1:] if token[:1] in "+-~?" else token, maxsplit=1)[0].lower()
        if mechanism != "all":
            continue
        if qualifier == "+":
            return Finding(
                "dns",
                "SPF record authorises any sender (+all)",
                "high",
                record,
                "End the SPF record with -all so only listed senders pass.",
            )
        if qualifier == "?":
            return Finding(
                "dns",
                "SPF record uses neutral all (?all)",
                "medium",
                record,
                "Replace ?all with -all so unlisted senders fail SPF.",
            )
        return None
    return None


def _dmarc_none_finding(line: str) -> Finding | None:
    """Flag a DMARC record whose p tag only monitors.

    Tags are judged by whole tag name, so sp=none beside
    p=reject is not read as the domain policy.
    """
    match = re.search(r"v=dmarc1\b", line, re.IGNORECASE)
    if not match:
        return None
    record = line[match.start() :].replace('"', " ").strip()
    for tag in record.split(";"):
        name, separator, value = tag.partition("=")
        if separator and name.strip().lower() == "p" and value.strip().lower() == "none":
            return Finding(
                "dns",
                "DMARC policy is none (monitoring only)",
                "medium",
                record,
                "Move DMARC from p=none to quarantine or reject once reports look clean.",
            )
    return None


def audit_dns_snapshot(text: str) -> list[Finding]:
    """Audit supplied DNS records text (one record per line)."""
    findings: list[Finding] = []
    upper = text.upper()
    if "SPF" not in upper and "V=SPF1" not in upper:
        findings.append(
            Finding(
                "dns",
                "No SPF record found in snapshot",
                "medium",
                "SPF record absent",
                "Publish an SPF record listing authorised senders.",
            )
        )
    if "DMARC" not in upper and "V=DMARC1" not in upper:
        findings.append(
            Finding(
                "dns",
                "No DMARC record found in snapshot",
                "medium",
                "DMARC record absent",
                "Publish a DMARC record, starting with p=none and moving to quarantine/reject.",
            )
        )
    if "DKIM" not in upper and "V=DKIM1" not in upper:
        findings.append(
            Finding(
                "dns",
                "No DKIM record found in snapshot",
                "low",
                "DKIM record absent",
                "Enable DKIM signing for outbound mail.",
            )
        )
    for line in text.splitlines():
        spf_finding = _spf_permissive_finding(line)
        if spf_finding:
            findings.append(spf_finding)
        dmarc_finding = _dmarc_none_finding(line)
        if dmarc_finding:
            findings.append(dmarc_finding)
        if "CNAME" in line.upper() and any(
            word in line.lower() for word in ("nxdomain", "not found", "dangling", "unclaimed")
        ):
            findings.append(
                Finding(
                    "dns",
                    "Possible dangling CNAME",
                    "high",
                    line.strip(),
                    "Remove or repoint CNAMEs whose targets no longer exist to prevent subdomain takeover.",
                )
            )
    return findings
