#!/usr/bin/env python3
"""Check ping reachability and TLS certificates for domains listed in a CSV."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import ipaddress
import json
import math
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")


try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
except ImportError:
    print(
        "Missing dependency: cryptography. Install it with: "
        "python -m pip install -r requirements.txt",
        file=sys.stderr,
    )
    raise SystemExit(2)


@dataclass
class CertificateInfo:
    domain: str
    ping_successful: bool = False
    ping_time_ms: float | None = None
    https_connection_successful: bool = False
    https_response_time_ms: float | None = None
    ip_address: str | None = None
    geo_location: str | None = None
    geo_coordinates: str | None = None
    ip_organization: str | None = None
    geo_error: str | None = None
    subject: str | None = None
    issuer: str | None = None
    valid_from: str | None = None
    valid_to: str | None = None
    serial_number: str | None = None
    thumbprint: str | None = None
    signature_algorithm: str | None = None
    sni_used: str | None = None
    subject_alternative_names: list[str] | None = None
    lifetime_days: float | None = None
    expires_in: int | None = None
    ca_name: str | None = None
    error: str | None = None
    www_domain: str | None = None
    www_https_connection_successful: bool = False
    www_https_response_time_ms: float | None = None
    www_ip_address: str | None = None
    www_geo_location: str | None = None
    www_geo_coordinates: str | None = None
    www_ip_organization: str | None = None
    www_geo_error: str | None = None
    www_subject: str | None = None
    www_issuer: str | None = None
    www_valid_from: str | None = None
    www_valid_to: str | None = None
    www_serial_number: str | None = None
    www_thumbprint: str | None = None
    www_signature_algorithm: str | None = None
    www_sni_used: str | None = None
    www_subject_alternative_names: list[str] | None = None
    www_lifetime_days: float | None = None
    www_expires_in: int | None = None
    www_ca_name: str | None = None
    www_error: str | None = None
    certificates_match: bool | None = None
    certificate_differences: list[str] = field(default_factory=list)


def format_name(name: x509.Name) -> str:
    """Format an X.509 name as comma-separated key/value pairs."""
    pieces = []
    for attribute in name:
        label = attribute.oid._name or attribute.oid.dotted_string
        pieces.append(f"{label}={attribute.value}")
    return ", ".join(pieces)


def ca_name(issuer: x509.Name) -> str:
    organizations = issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if organizations:
        return organizations[0].value
    common_names = issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    if common_names:
        return common_names[0].value
    return format_name(issuer)


@lru_cache(maxsize=2048)
def geolocate_ip(ip_address: str) -> dict[str, str | None]:
    """Look up a public IP address using the no-key ipwho.is endpoint."""
    address = ipaddress.ip_address(ip_address)
    if not address.is_global:
        return {
            "geo_location": None,
            "geo_coordinates": None,
            "ip_organization": None,
            "geo_error": "Geolocation skipped for a non-public IP address",
        }

    url = f"https://ipwho.is/{quote(ip_address, safe='')}"
    try:
        with urlopen(url, timeout=5) as response:
            data = json.load(response)
    except (OSError, URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {
            "geo_location": None,
            "geo_coordinates": None,
            "ip_organization": None,
            "geo_error": f"Geolocation lookup failed: {exc}",
        }
    if not data.get("success"):
        return {
            "geo_location": None,
            "geo_coordinates": None,
            "ip_organization": None,
            "geo_error": f"Geolocation lookup failed: {data.get('message', 'unknown API error')}",
        }

    location = ", ".join(
        part for part in (data.get("city"), data.get("region"), data.get("country")) if part
    ) or None
    latitude, longitude = data.get("latitude"), data.get("longitude")
    coordinates = f"{latitude}, {longitude}" if latitude is not None and longitude is not None else None
    connection = data.get("connection") or {}
    return {
        "geo_location": location,
        "geo_coordinates": coordinates,
        "ip_organization": connection.get("org") or connection.get("isp"),
        "geo_error": None,
    }


def certificate_details(
    hostname: str,
    timeout: float,
    connect_ip: str | None = None,
    include_geolocation: bool = False,
) -> dict[str, Any]:
    """Connect with SNI and return the peer certificate, including invalid certs."""
    import socket
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # This utility inspects certificates, including expired or misconfigured ones.
    # It sends no application data over the connection.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    started = time.perf_counter()
    remote_ip = None
    with socket.create_connection((connect_ip or hostname, 443), timeout=timeout) as raw_socket:
        raw_socket.settimeout(timeout)
        with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
            der_certificate = tls_socket.getpeercert(binary_form=True)
            remote_ip = tls_socket.getpeername()[0]

    if not der_certificate:
        raise ValueError("The server did not provide a certificate")
    cert = x509.load_der_x509_certificate(der_certificate)
    now = datetime.now(timezone.utc)
    valid_from = (
        cert.not_valid_before_utc
        if hasattr(cert, "not_valid_before_utc")
        else cert.not_valid_before.replace(tzinfo=timezone.utc)
    )
    valid_to = (
        cert.not_valid_after_utc
        if hasattr(cert, "not_valid_after_utc")
        else cert.not_valid_after.replace(tzinfo=timezone.utc)
    )
    sans: list[str] = []
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for value in extension.value:
            if isinstance(value, x509.DNSName):
                sans.append(f"DNS Name={value.value}")
            elif isinstance(value, x509.IPAddress):
                sans.append(f"IP Address={value.value}")
            elif isinstance(value, x509.RFC822Name):
                sans.append(f"RFC822 Name={value.value}")
            elif isinstance(value, x509.UniformResourceIdentifier):
                sans.append(f"URI={value.value}")
            elif isinstance(value, x509.DirectoryName):
                sans.append(f"Directory Name={format_name(value.value)}")
            elif isinstance(value, x509.RegisteredID):
                sans.append(f"Registered ID={value.value.dotted_string}")
            else:
                sans.append(str(value))
    except x509.ExtensionNotFound:
        pass

    details = {
        "ip_address": remote_ip,
        "subject": format_name(cert.subject),
        "issuer": format_name(cert.issuer),
        "valid_from": valid_from.isoformat(),
        "valid_to": valid_to.isoformat(),
        "serial_number": format(cert.serial_number, "X"),
        "thumbprint": cert.fingerprint(hashes.SHA1()).hex().upper(),
        "signature_algorithm": {
            "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
            "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
            "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
            "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
            "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
            "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
            "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
            "1.3.101.112": "Ed25519",
        }.get(cert.signature_algorithm_oid.dotted_string, cert.signature_algorithm_oid.dotted_string),
        "sni_used": hostname,
        "subject_alternative_names": sans,
        "lifetime_days": round((valid_to - valid_from).total_seconds() / 86400, 2),
        "expires_in": math.ceil((valid_to - now).total_seconds() / 86400),
        "ca_name": ca_name(cert.issuer),
        "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
    }
    if include_geolocation:
        details.update(geolocate_ip(remote_ip))
    return details


def ping_domain(hostname: str, timeout: float) -> tuple[bool, float | None]:
    if platform.system() == "Windows":
        command = ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), hostname]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), hostname]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout + 1,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    if completed.returncode != 0:
        return False, None
    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", completed.stdout + completed.stderr, re.I)
    return True, float(match.group(1)) if match else None


def inspect_domain(
    domain: str,
    timeout: float,
    check_www: bool = True,
    connect_ip: str | None = None,
    include_geolocation: bool = False,
) -> CertificateInfo:
    domain = domain.strip().rstrip(".")
    result = CertificateInfo(domain=domain, ip_address=connect_ip)
    if check_www:
        result.www_domain = domain if domain.lower().startswith("www.") else f"www.{domain}"

    result.ping_successful, result.ping_time_ms = ping_domain(connect_ip or domain, timeout)
    if not result.ping_successful:
        result.error = "Ping failed or ICMP is blocked"

    try:
        details = certificate_details(domain, timeout, connect_ip, include_geolocation)
        for key, value in details.items():
            if key != "response_time_ms":
                setattr(result, key, value)
        result.https_response_time_ms = details["response_time_ms"]
        result.https_connection_successful = True
    except Exception as exc:  # preserve per-host failures and continue the batch
        result.error = f"Failed to retrieve certificate: {exc}"

    if check_www and result.www_domain != domain:
        try:
            details = certificate_details(result.www_domain, timeout, connect_ip, include_geolocation)
            for key, value in details.items():
                if key == "response_time_ms":
                    result.www_https_response_time_ms = value
                else:
                    setattr(result, f"www_{key}", value)
            result.www_https_connection_successful = True
        except Exception as exc:  # preserve per-host failures and continue the batch
            result.www_error = f"Failed to retrieve certificate: {exc}"

    if result.https_connection_successful and result.www_https_connection_successful:
        comparisons = (
            ("Thumbprint", result.thumbprint, result.www_thumbprint),
            ("Valid To", result.valid_to, result.www_valid_to),
            ("Valid From", result.valid_from, result.www_valid_from),
            ("CA Name", result.ca_name, result.www_ca_name),
            ("Serial Number", result.serial_number, result.www_serial_number),
        )
        result.certificate_differences = [
            f"{label} (Base: {base} | www: {www})"
            for label, base, www in comparisons
            if base != www
        ]
        result.certificates_match = not result.certificate_differences
    return result


def format_certificate_output(info: CertificateInfo) -> str:
    lines = ["", "====================== Certificate Information ======================", ""]
    if not info.https_connection_successful:
        lines.append(f"Failed to establish HTTPS connection to {info.domain}")
        if info.ip_address:
            lines.append(f"Target IP:            {info.ip_address}")
        if info.error:
            lines.append(info.error)
        lines.append("==================================================================")
        return "\n".join(lines) + "\n\n"

    def add_certificate(title: str, hostname: str, prefix: str) -> None:
        if title:
            lines.extend(["", f"====================== {title} ======================", ""])
        fields = (
            ("IP Address", "ip_address"),
            ("Geolocation", "geo_location"),
            ("Coordinates", "geo_coordinates"),
            ("IP Organization", "ip_organization"),
            ("Subject", "subject"),
            ("Issuer", "issuer"),
            ("Valid From", "valid_from"),
            ("Valid To", "valid_to"),
            ("Serial Number", "serial_number"),
            ("Thumbprint", "thumbprint"),
            ("Signature Algorithm", "signature_algorithm"),
            ("SNI Used", "sni_used"),
        )
        lines.append(f"Server:               {hostname}")
        for label, key in fields:
            lines.append(f"{label + ':':<22}{getattr(info, prefix + key)}")
        geo_error = getattr(info, prefix + "geo_error")
        if geo_error:
            lines.append(f"Geolocation Note:     {geo_error}")
        lines.append("Subject Alternative Names:")
        names = getattr(info, prefix + "subject_alternative_names") or []
        lines.extend(f"                       {name}" for name in names) if names else lines.append("                       None")
        lines.append(f"Expires In:           {getattr(info, prefix + 'expires_in')} days")
        lines.append(f"Total Lifetime:       {getattr(info, prefix + 'lifetime_days'):.2f} days")
        lines.append(f"Certificate Authority: {getattr(info, prefix + 'ca_name')}")

    add_certificate("", info.domain, "")
    if info.www_https_connection_successful:
        add_certificate("WWW Certificate Information", info.www_domain or "", "www_")
        lines.extend(["", "====================== Certificate Comparison ======================", ""])
        if info.certificates_match:
            lines.append(f"The certificates for {info.domain} and {info.www_domain} are identical.")
        else:
            lines.append(f"The certificates for {info.domain} and {info.www_domain} differ in the following ways:")
            lines.extend(f"- {difference}" for difference in info.certificate_differences)
    lines.extend(["==================================================================", ""])
    if info.www_error:
        lines.append(f"WWW probe error for {info.www_domain}: {info.www_error}")
    return "\n".join(lines) + "\n"


def read_domains(csv_path: Path, max_domains: int) -> list[str]:
    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("CSV file is empty or has no header row")
        columns = {name.lower(): name for name in reader.fieldnames if name}
        domain_column = next((columns[name] for name in columns if "domain" in name), None)
        rows = list(reader)
    if not domain_column:
        domain_column = next(
            (name for name in reader.fieldnames if any((row.get(name) or "").strip() for row in rows)),
            None,
        )
    if not domain_column:
        raise ValueError("Could not find a domain column in the CSV")
    domains = [(row.get(domain_column) or "").strip() for row in rows]
    return [domain for domain in domains if domain][:max_domains]


def nslookup_io_addresses(domain: str, timeout: float) -> list[str]:
    """Collect unique A/AAAA answers across nslookup.io's public resolvers."""
    addresses: set[str] = set()
    endpoint = "https://www.nslookup.io/api/v1/propagation"
    for record_type in ("A", "AAAA"):
        request_body = json.dumps({"domain": domain, "recordType": record_type}).encode("utf-8")
        request = Request(
            endpoint,
            data=request_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=timeout) as response:
            payload = json.load(response)
        for server_result in payload.get("results", []):
            if not server_result.get("success"):
                continue
            for answer in server_result.get("answer") or []:
                record = answer.get("record") or {}
                raw_address = record.get("ipv4") or record.get("ipv6") or record.get("raw")
                try:
                    address = str(ipaddress.ip_address(raw_address))
                except (ValueError, TypeError):
                    continue
                if (record_type == "A") == (ipaddress.ip_address(address).version == 4):
                    addresses.add(address)
    return sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))


def doh_addresses(domain: str, timeout: float, provider: str) -> list[str]:
    """Resolve A and AAAA records through Google's or Cloudflare's JSON DoH API."""
    if provider == "google":
        endpoint = "https://dns.google/resolve"
    elif provider == "cloudflare":
        endpoint = "https://cloudflare-dns.com/dns-query"
    else:
        raise ValueError(f"Unsupported DNS-over-HTTPS provider: {provider}")

    addresses: set[str] = set()
    for record_type, record_number in (("A", 1), ("AAAA", 28)):
        query = urlencode({"name": domain, "type": record_type})
        request = Request(
            f"{endpoint}?{query}",
            headers={"Accept": "application/dns-json"},
        )
        with urlopen(request, timeout=timeout) as response:
            payload = json.load(response)
        if payload.get("Status") != 0:
            continue
        for answer in payload.get("Answer") or []:
            if answer.get("type") != record_number:
                continue
            try:
                addresses.add(str(ipaddress.ip_address(answer.get("data"))))
            except (ValueError, TypeError):
                continue
    return sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))


def domainee_addresses(domain: str, timeout: float) -> list[str]:
    """Collect unique A/AAAA answers from Domainee's public-resolver propagation API."""
    endpoint = "https://api.domainee.dev/v1/tools/dns-propagation-checker"
    addresses: set[str] = set()
    for record_type in ("A", "AAAA"):
        request = Request(
            f"{endpoint}?{urlencode({'host': domain, 'type': record_type})}",
            headers={"Accept": "application/json"},
        )
        with urlopen(request, timeout=timeout) as response:
            payload = json.load(response)
        if not payload.get("ok"):
            error = payload.get("error") or {}
            raise ValueError(f"Domainee lookup failed: {error.get('code', 'unknown error')}")
        data = payload.get("data") or {}
        for resolver_result in data.get("results", []):
            if not resolver_result.get("ok"):
                continue
            for raw_address in resolver_result.get("answers") or []:
                try:
                    addresses.add(str(ipaddress.ip_address(raw_address)))
                except (ValueError, TypeError):
                    continue
    return sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))


def system_dns_addresses(domain: str) -> list[str]:
    """Return the unique A/AAAA addresses from the system resolver."""
    import socket

    records = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
    addresses = {str(ipaddress.ip_address(record[4][0])) for record in records}
    return sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))


def grouped_certificate_rows(infos: list[CertificateInfo]) -> list[dict[str, str]]:
    """Group hostnames and IPs by certificate serial number."""
    grouped: dict[str, dict[str, Any]] = {}
    for info in infos:
        if not info.https_connection_successful or not info.ip_address or not info.serial_number:
            continue
        row = grouped.setdefault(
            info.serial_number,
            {
                "hosts": set(),
                "addresses": {},
                "expiry": info.valid_to or "Unknown",
                "serial": info.serial_number,
            },
        )
        row["hosts"].add(info.domain)
        row["addresses"][info.ip_address] = info.geo_location or "Unknown"
    return [
        {
            "hosts": ", ".join(sorted(row["hosts"])),
            "ips": ", ".join(sorted(row["addresses"])),
            "geolocation": "; ".join(
                f"{ip}: {location}" for ip, location in sorted(row["addresses"].items())
            ),
            "expiry": row["expiry"],
            "serial": row["serial"],
        }
        for _, row in sorted(grouped.items())
    ]


def format_grouped_certificate_table(infos: list[CertificateInfo]) -> str:
    """Render a Markdown table grouped by certificate serial number."""
    rows = grouped_certificate_rows(infos)
    headers = ("Full hostnames", "IP address(es)", "Geolocation by IP", "Expiry (UTC)", "Serial number")
    table = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        hostnames = "<br>".join(row["hosts"].split(", "))
        cells = (hostnames, row["ips"], row["geolocation"], row["expiry"], row["serial"])
        table.append("| " + " | ".join(cells) + " |")
    return "\n".join(table) + "\n"


def format_serial_subject_summary(infos: list[CertificateInfo], limit: int = 5) -> str:
    """Render the most frequently observed serial numbers with subject common names."""
    grouped: dict[str, dict[str, Any]] = {}

    def add_observation(serial: str | None, subject: str | None) -> None:
        if not serial:
            return
        row = grouped.setdefault(serial, {"count": 0, "subjects": set()})
        row["count"] += 1
        if subject:
            match = re.search(r"(?:^|,\s*)commonName=([^,]+)", subject)
            row["subjects"].add(match.group(1).strip() if match else subject)

    for info in infos:
        if info.https_connection_successful:
            add_observation(info.serial_number, info.subject)
        if info.www_https_connection_successful:
            add_observation(info.www_serial_number, info.www_subject)

    ranked = sorted(grouped.items(), key=lambda item: (-item[1]["count"], item[0]))[:limit]
    lines = [
        "",
        f"Top {min(limit, len(grouped))} Certificate Serial Numbers by Observation Count:",
        f"Unique serial numbers: {len(grouped)}; certificate observations: {sum(row['count'] for row in grouped.values())}",
        "| Serial number | Subject common name | Observations |",
        "|---|---|---:|",
    ]
    for serial, row in ranked:
        subject = "; ".join(sorted(row["subjects"])) or "Unknown"
        escaped_subject = subject.replace("|", "\\|")
        lines.append(f"| `{serial}` | {escaped_subject} | {row['count']} |")
    return "\n".join(lines) + "\n"


def fallback_dns_addresses(domain: str) -> list[str]:
    """Use system DNS when a remote resolver lookup fails."""
    return system_dns_addresses(domain)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv-path", type=Path, default=Path("majestic_million.csv"), help="CSV containing a Domain column")
    parser.add_argument(
        "--domains",
        nargs="+",
        metavar="HOSTNAME",
        help="hostnames to check directly instead of reading --csv-path",
    )
    parser.add_argument("--max-domains", type=int, default=100, help="maximum number of domains to check")
    parser.add_argument("--log-path", type=Path, default=Path("domain_certificates_log.txt"), help="text report output path")
    parser.add_argument("--timeout", type=float, default=5, help="timeout in seconds for each ping and TLS probe")
    parser.add_argument("--throttle-limit", type=int, default=8, help="number of domains to check concurrently (1-50)")
    parser.add_argument("--no-www", action="store_true", help="skip the www hostname certificate probe and comparison")
    parser.add_argument(
        "--dns-source",
        choices=("system", "nslookup.io", "google", "cloudflare", "domainee"),
        default="system",
        help="resolver source: system, nslookup.io, Google or Cloudflare DoH, or Domainee propagation API",
    )
    parser.add_argument(
        "--geolocate-ip",
        action="store_true",
        help="send each connected public peer IP to ipwho.is for location and organization",
    )
    parser.add_argument(
        "--summary-table",
        action="store_true",
        help="write a Markdown table grouping full hostnames and IPs by certificate serial number",
    )
    args = parser.parse_args()
    if args.max_domains < 1:
        parser.error("--max-domains must be at least 1")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if not 1 <= args.throttle_limit <= 50:
        parser.error("--throttle-limit must be between 1 and 50")
    return args


def main() -> int:
    args = parse_args()
    if args.domains:
        domains = [domain.strip().rstrip(".") for domain in args.domains if domain.strip()][:args.max_domains]
    else:
        if not args.csv_path.is_file():
            print(f"Error: CSV file not found: {args.csv_path}", file=sys.stderr)
            return 1
        try:
            domains = read_domains(args.csv_path, args.max_domains)
        except (OSError, csv.Error, ValueError) as exc:
            print(f"Error loading CSV file: {exc}", file=sys.stderr)
            return 1
    if not domains:
        print("Error: no domain values found in the selected CSV rows", file=sys.stderr)
        return 1

    targets: list[tuple[str, str]] = []
    resolution_failures: list[CertificateInfo] = []
    if args.dns_source == "system":
        print(f"Resolving DNS for {len(domains)} domains with up to {args.throttle_limit} workers...", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.throttle_limit) as pool:
            futures = {pool.submit(system_dns_addresses, domain): domain for domain in domains}
            for completed, future in enumerate(concurrent.futures.as_completed(futures), start=1):
                domain = futures[future]
                try:
                    addresses = future.result()
                    if addresses:
                        targets.extend((domain, address) for address in addresses)
                    else:
                        resolution_failures.append(
                            CertificateInfo(domain=domain, error="DNS returned no A or AAAA addresses")
                        )
                except (OSError, TimeoutError, ValueError) as exc:
                    resolution_failures.append(CertificateInfo(domain=domain, error=f"DNS resolution failed: {exc}"))
                if completed % 500 == 0 or completed == len(domains):
                    print(f"DNS progress: {completed}/{len(domains)} domains resolved", flush=True)
    else:
        for domain in domains:
            try:
                addresses = (
                    nslookup_io_addresses(domain, args.timeout)
                    if args.dns_source == "nslookup.io"
                    else domainee_addresses(domain, args.timeout)
                    if args.dns_source == "domainee"
                    else doh_addresses(domain, args.timeout, args.dns_source)
                )
                if not addresses:
                    addresses = fallback_dns_addresses(domain)
                    print(f"{args.dns_source} returned no addresses for {domain}; using system DNS fallback.")
                if not addresses:
                    resolution_failures.append(CertificateInfo(domain=domain, error="DNS returned no A or AAAA addresses"))
                else:
                    targets.extend((domain, address) for address in addresses)
            except (OSError, URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
                try:
                    addresses = fallback_dns_addresses(domain)
                    print(f"{args.dns_source} lookup failed for {domain}: {exc}; using system DNS fallback.")
                    targets.extend((domain, address) for address in addresses)
                    if not addresses:
                        resolution_failures.append(CertificateInfo(domain=domain, error="Fallback DNS returned no A or AAAA addresses"))
                except OSError as fallback_exc:
                    resolution_failures.append(
                        CertificateInfo(domain=domain, error=f"{args.dns_source} failed: {exc}; fallback DNS failed: {fallback_exc}")
                    )

    args.log_path.parent.mkdir(parents=True, exist_ok=True)
    successful = 0
    ca_counts: dict[str, int] = {}
    certificate_results: list[CertificateInfo] = []
    total_records = len(targets) + len(resolution_failures)
    print(f"Starting to process {total_records} domain/IP records from {len(domains)} domains...")
    try:
        with args.log_path.open("w", encoding="utf-8", newline="\n") as log_file:
            for info in resolution_failures:
                report = format_certificate_output(info)
                print(report, end="")
                log_file.write(report)
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.throttle_limit) as pool:
                futures = {
                    pool.submit(
                        inspect_domain, domain, args.timeout, not args.no_www, address, args.geolocate_ip
                    ): (domain, address)
                    for domain, address in targets
                }
                for completed, future in enumerate(concurrent.futures.as_completed(futures), start=1):
                    domain, address = futures[future]
                    try:
                        info = future.result()
                    except Exception as exc:
                        info = CertificateInfo(domain=domain, ip_address=address, error=f"Unexpected error: {exc}")
                    report = format_certificate_output(info)
                    print(report, end="")
                    log_file.write(report)
                    if info.https_connection_successful:
                        successful += 1
                        if info.ca_name:
                            ca_counts[info.ca_name] = ca_counts.get(info.ca_name, 0) + 1
                    if info.https_connection_successful or info.www_https_connection_successful:
                        certificate_results.append(info)
                    print(f"Progress: {completed}/{len(targets)} domain/IP records")

            serial_summary = format_serial_subject_summary(certificate_results)
            print(serial_summary, end="")
            log_file.write(serial_summary)

            if args.summary_table:
                table = format_grouped_certificate_table(certificate_results)
                print(table, end="")
                log_file.write(table)

            summary = [
                "",
                "Summary:",
                f"Input domains processed: {len(domains)}",
                f"Domain/IP records processed: {total_records}",
                f"Successful HTTPS connections: {successful}",
                "",
                "Certificate Authority Statistics:",
            ]
            for authority, count in sorted(ca_counts.items(), key=lambda item: item[1], reverse=True):
                percentage = count / successful * 100 if successful else 0
                summary.append(f"{authority}: {count} ({percentage:.2f}%)")
            summary.append("\nDomain certificate testing completed.")
            text = "\n".join(summary) + "\n"
            print(text, end="")
            log_file.write(text)
    except OSError as exc:
        print(f"Error writing report to {args.log_path}: {exc}", file=sys.stderr)
        return 1
    print(f"Results saved to {args.log_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
