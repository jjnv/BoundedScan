from __future__ import annotations

import http.client
from ipaddress import ip_address
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

from app.schemas import (
    HttpObservation,
    PortObservation,
    ScanJob,
    ScanProfile,
    ScanRunResult,
    ScanTargetResult,
    TlsObservation,
)


DEFAULT_PORTS: dict[ScanProfile, list[int]] = {
    ScanProfile.passive_discovery: [],
    ScanProfile.fingerprint_only: [80, 443, 8080, 8443],
    ScanProfile.low_impact_external_baseline: [22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200],
}

SERVICE_HINTS = {
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9200: "opensearch-elasticsearch",
    3000: "http-dev",
    5000: "http-dev",
    8000: "http-alt",
    8888: "http-alt",
}

HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8888}
HTTPS_PORTS = {443, 8443}


class TitleParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data.strip())

    @property
    def title(self) -> str | None:
        value = " ".join(part for part in self.title_parts if part).strip()
        return value[:200] if value else None


def selected_ports(job: ScanJob) -> list[int]:
    ports = job.ports if job.ports is not None else DEFAULT_PORTS[job.scan_profile]
    return sorted({port for port in ports if 1 <= port <= 65535})


def resolve_target(target: str) -> tuple[list[str], list[str]]:
    try:
        ip_address(target)
        return [target], []
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        return [], [f"dns resolution failed: {exc}"]
    ips = sorted({info[4][0] for info in infos})
    return ips, []


def probe_tcp(host: str, port: int, timeout: float = 1.5) -> PortObservation:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(0.25)
            banner = None
            try:
                data = sock.recv(160)
                if data:
                    banner = data.decode("utf-8", errors="replace").strip()[:160]
            except OSError:
                pass
            return PortObservation(
                target=host,
                port=port,
                state="open",
                banner=banner,
                service_hint=SERVICE_HINTS.get(port),
            )
    except TimeoutError:
        return PortObservation(target=host, port=port, state="filtered", service_hint=SERVICE_HINTS.get(port), error="timeout")
    except OSError as exc:
        message = str(exc).lower()
        state = "closed" if "refused" in message or "actively refused" in message else "error"
        return PortObservation(target=host, port=port, state=state, service_hint=SERVICE_HINTS.get(port), error=str(exc))


def probe_http(host: str, port: int, scheme: str, timeout: float = 3.0) -> HttpObservation:
    connection_class = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    try:
        connection = connection_class(host, port=port, timeout=timeout)
        connection.request("GET", "/", headers={"User-Agent": "BoundedScan/0.1 defensive scanner"})
        response = connection.getresponse()
        body = response.read(8192)
        headers = {key.lower(): value for key, value in response.getheaders()}
        parser = TitleParser()
        content_type = headers.get("content-type", "")
        if "html" in content_type.lower():
            parser.feed(body.decode("utf-8", errors="ignore"))
        connection.close()
        return HttpObservation(
            target=host,
            port=port,
            scheme=scheme,  # type: ignore[arg-type]
            status_code=response.status,
            server=headers.get("server"),
            title=parser.title,
            headers=headers,
        )
    except (OSError, http.client.HTTPException) as exc:
        return HttpObservation(target=host, port=port, scheme=scheme, error=str(exc))  # type: ignore[arg-type]


def parse_cert_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None


def cert_name(name: tuple[tuple[tuple[str, str], ...], ...] | None) -> str | None:
    if not name:
        return None
    parts: list[str] = []
    for group in name:
        for key, value in group:
            if key in {"commonName", "organizationName"}:
                parts.append(f"{key}={value}")
    return ", ".join(parts)[:240] if parts else None


def probe_tls(host: str, port: int, timeout: float = 3.0) -> TlsObservation:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                not_after = parse_cert_datetime(cert.get("notAfter") if cert else None)
                days_until_expiry = None
                if not_after:
                    days_until_expiry = (not_after - datetime.now(timezone.utc)).days
                cipher = tls_sock.cipher()
                return TlsObservation(
                    target=host,
                    port=port,
                    protocol_version=tls_sock.version(),
                    cipher=cipher[0] if cipher else None,
                    subject=cert_name(cert.get("subject") if cert else None),
                    issuer=cert_name(cert.get("issuer") if cert else None),
                    not_after=not_after,
                    days_until_expiry=days_until_expiry,
                )
    except OSError as exc:
        return TlsObservation(target=host, port=port, error=str(exc))


def scan_target(target: str, ports: list[int], profile: ScanProfile, max_workers: int = 12) -> ScanTargetResult:
    resolved_ips, errors = resolve_target(target)
    result = ScanTargetResult(target=target, resolved_ips=resolved_ips, errors=errors)
    if profile == ScanProfile.passive_discovery or not ports:
        return result

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(probe_tcp, target, port): port
            for port in ports
        }
        for future in as_completed(future_map):
            result.ports.append(future.result())

    open_ports = sorted(port.port for port in result.ports if port.state == "open")
    for port in open_ports:
        if port in HTTPS_PORTS:
            result.tls.append(probe_tls(target, port))
            result.http.append(probe_http(target, port, "https"))
        elif port in HTTP_PORTS:
            result.http.append(probe_http(target, port, "http"))

    result.ports.sort(key=lambda item: item.port)
    return result


def run_scan(job: ScanJob) -> ScanRunResult:
    ports = selected_ports(job)
    results = [scan_target(target, ports, job.scan_profile) for target in job.targets]
    return ScanRunResult(
        job_id=job.id,
        profile=job.scan_profile,
        targets_scanned=len(results),
        open_ports=sum(1 for result in results for port in result.ports if port.state == "open"),
        findings_created=0,
        results=results,
    )
