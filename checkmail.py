#!/usr/bin/env python3
"""Simple bulk email verifier CLI.

Checks:
1) Syntax validation
2) DNS MX lookup
3) Optional SMTP RCPT probe (best-effort)

Note: SMTP probing is heuristic and may be blocked by providers.
"""

from __future__ import annotations

import argparse
import csv
import re
import smtplib
import socket
import subprocess
from dataclasses import dataclass, asdict
from email.utils import parseaddr
from pathlib import Path
from typing import Iterable

try:
    import dns.resolver  # type: ignore
except Exception:  # optional dependency
    dns = None

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")


@dataclass
class VerificationResult:
    email: str
    syntax_valid: bool
    domain: str
    has_mx: bool
    smtp_status: str
    details: str


def normalize_email(raw: str) -> str:
    _, addr = parseaddr((raw or "").strip())
    return addr.lower().strip()


def is_syntax_valid(email: str) -> bool:
    if not email or len(email) > 320:
        return False
    return bool(EMAIL_REGEX.match(email))


def extract_domain(email: str) -> str:
    if "@" not in email:
        return ""
    return email.rsplit("@", 1)[1].strip().lower()


def lookup_mx_with_nslookup(domain: str, timeout: float = 5.0) -> list[str]:
    try:
        proc = subprocess.run(
            ["nslookup", "-type=mx", domain],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    hosts: list[str] = []
    for raw in (proc.stdout or "").splitlines():
        line = raw.strip()
        if "mail exchanger =" in line:
            host = line.split("mail exchanger =", 1)[1].strip().rstrip(".")
            if host:
                hosts.append(host)
    return hosts


def lookup_mx(domain: str, timeout: float = 5.0) -> list[str]:
    if not domain:
        return []

    if dns is not None:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = timeout
        answers = resolver.resolve(domain, "MX")
        hosts: list[tuple[int, str]] = []
        for ans in answers:
            hosts.append((int(ans.preference), str(ans.exchange).rstrip(".")))
        hosts.sort(key=lambda x: x[0])
        return [h for _, h in hosts]

    hosts = lookup_mx_with_nslookup(domain, timeout=timeout)
    if hosts:
        return hosts

    raise RuntimeError("dns_lookup_unavailable")


def smtp_probe(mx_hosts: list[str], recipient: str, helo: str, sender: str, timeout: float = 8.0) -> tuple[str, str]:
    if not mx_hosts:
        return "skipped", "no_mx"

    for host in mx_hosts:
        try:
            with smtplib.SMTP(host=host, port=25, timeout=timeout) as server:
                server.ehlo(helo)
                try:
                    server.starttls()
                    server.ehlo(helo)
                except smtplib.SMTPException:
                    # TLS is optional for this heuristic probe.
                    pass

                mail_code, mail_msg = server.mail(sender)
                if mail_code >= 400:
                    return "unknown", f"MAIL FROM rejected: {mail_code} {mail_msg.decode(errors='ignore')}"

                rcpt_code, rcpt_msg = server.rcpt(recipient)
                msg = rcpt_msg.decode(errors="ignore") if isinstance(rcpt_msg, (bytes, bytearray)) else str(rcpt_msg)
                if 200 <= rcpt_code < 300:
                    return "deliverable", f"RCPT accepted by {host}: {rcpt_code} {msg}"
                if rcpt_code in (450, 451, 452):
                    return "unknown", f"Temporary SMTP response from {host}: {rcpt_code} {msg}"
                if rcpt_code in (550, 551, 552, 553, 554):
                    return "undeliverable", f"RCPT rejected by {host}: {rcpt_code} {msg}"
                return "unknown", f"Unexpected SMTP response from {host}: {rcpt_code} {msg}"
        except (socket.timeout, TimeoutError):
            continue
        except (smtplib.SMTPException, OSError) as err:
            last = str(err)
            continue
    return "unknown", locals().get("last", "all_mx_failed")


def verify_email(email: str, do_smtp: bool, helo: str, sender: str, dns_timeout: float, smtp_timeout: float) -> VerificationResult:
    normalized = normalize_email(email)
    syntax_ok = is_syntax_valid(normalized)
    domain = extract_domain(normalized)

    if not syntax_ok:
        return VerificationResult(
            email=normalized or email,
            syntax_valid=False,
            domain=domain,
            has_mx=False,
            smtp_status="invalid",
            details="Invalid email syntax",
        )

    try:
        mx_hosts = lookup_mx(domain, timeout=dns_timeout)
    except Exception as err:  # DNS exceptions vary by resolver backend
        details = "DNS lookup unavailable (install dnspython or ensure nslookup exists)" if "dns_lookup_unavailable" in str(err) else f"DNS lookup failed: {err}"
        return VerificationResult(
            email=normalized,
            syntax_valid=True,
            domain=domain,
            has_mx=False,
            smtp_status="unknown",
            details=details,
        )

    if not mx_hosts:
        return VerificationResult(
            email=normalized,
            syntax_valid=True,
            domain=domain,
            has_mx=False,
            smtp_status="undeliverable",
            details="No MX records",
        )

    if not do_smtp:
        return VerificationResult(
            email=normalized,
            syntax_valid=True,
            domain=domain,
            has_mx=True,
            smtp_status="unknown",
            details=f"MX found: {', '.join(mx_hosts[:3])}",
        )

    status, details = smtp_probe(mx_hosts, normalized, helo=helo, sender=sender, timeout=smtp_timeout)
    return VerificationResult(
        email=normalized,
        syntax_valid=True,
        domain=domain,
        has_mx=True,
        smtp_status=status,
        details=details,
    )


def read_emails(path: Path) -> Iterable[str]:
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            yield line


def write_csv(path: Path, results: list[VerificationResult]) -> None:
    fields = ["email", "syntax_valid", "domain", "has_mx", "smtp_status", "details"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in results:
            writer.writerow(asdict(row))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bulk email verification CLI")
    parser.add_argument("--input", required=True, type=Path, help="Path to text file of emails, one per line")
    parser.add_argument("--output", required=True, type=Path, help="Path to output CSV")
    parser.add_argument("--smtp", action="store_true", help="Enable SMTP RCPT probe")
    parser.add_argument("--helo", default="localhost", help="HELO/EHLO hostname")
    parser.add_argument("--sender", default="noreply@localhost", help="MAIL FROM used during SMTP probe")
    parser.add_argument("--dns-timeout", type=float, default=5.0, help="DNS timeout in seconds")
    parser.add_argument("--smtp-timeout", type=float, default=8.0, help="SMTP timeout in seconds")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    emails = list(read_emails(args.input))
    results = [
        verify_email(
            email,
            do_smtp=args.smtp,
            helo=args.helo,
            sender=args.sender,
            dns_timeout=args.dns_timeout,
            smtp_timeout=args.smtp_timeout,
        )
        for email in emails
    ]

    write_csv(args.output, results)
    deliverable = sum(1 for r in results if r.smtp_status == "deliverable")
    invalid = sum(1 for r in results if r.smtp_status in {"invalid", "undeliverable"})
    print(f"Processed {len(results)} emails | deliverable={deliverable} | invalid_or_undeliverable={invalid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
