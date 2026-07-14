from __future__ import annotations

import hashlib
import http.client
import re
import socket
import time
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from app.schemas import (
    OffensiveValidationJob,
    OffensiveValidationObservation,
    OffensiveValidationPlan,
    OffensiveValidationPlanStep,
    OffensiveValidationProfile,
    OffensiveValidationResult,
    RulesOfEngagement,
)


SENSITIVE_PORTS = {
    22: "Remote administration service is reachable",
    3389: "Remote desktop service is reachable",
    5900: "Remote console service is reachable",
    6379: "Data store service is reachable",
    9200: "Search/index service is reachable",
    1433: "Database service is reachable",
    1521: "Database service is reachable",
    3306: "Database service is reachable",
    5432: "Database service is reachable",
}

WEB_PORTS = {80: "http", 443: "https", 8080: "http", 8443: "https"}
AGGRESSIVE_TECHNIQUES = {
    "active_web_crawl",
    "bounded_fuzzing",
    "authz_probe",
    "template_vuln_validation",
    "exposure_chaining",
}
KNOWN_TECHNIQUES = AGGRESSIVE_TECHNIQUES | {"safe_validation", "tcp_exposure", "http_controls"}
ALWAYS_PROHIBITED = {
    "exploit_execution",
    "real_rce",
    "reverse_shell",
    "persistence",
    "evasion",
    "credential_dumping",
    "credential_attack",
    "auth_bypass",
    "lateral_movement",
    "data_exfiltration",
    "destructive_testing",
}
FUZZ_PATHS = ("/.git/HEAD", "/.env", "/server-status", "/debug", "/actuator", "/swagger")
AUTHZ_PATHS = ("/admin", "/manage", "/internal", "/api/admin")
MAX_RESPONSE_BYTES = 64 * 1024


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class RequestBudget:
    max_requests: int
    max_duration_seconds: int
    rate_limit_rps: int
    started_at: float = field(default_factory=time.monotonic)
    requests: int = 0
    last_request_at: float = 0.0
    stopped_reason: str | None = None

    def before_request(self) -> None:
        if self.requests >= self.max_requests:
            self.stopped_reason = "request budget exhausted"
            raise BudgetExceeded(self.stopped_reason)
        if time.monotonic() - self.started_at >= self.max_duration_seconds:
            self.stopped_reason = "duration budget exhausted"
            raise BudgetExceeded(self.stopped_reason)
        delay = (1 / self.rate_limit_rps) - (time.monotonic() - self.last_request_at)
        if delay > 0:
            time.sleep(delay)
        self.requests += 1
        self.last_request_at = time.monotonic()


@dataclass
class HttpSample:
    path: str
    status: int
    headers: dict[str, str]
    body: bytes


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in {"a", "link"}:
            return
        for key, value in attrs:
            if key == "href" and value:
                self.links.append(value)


def _redact(text: str) -> str:
    redacted = re.sub(
        r"(?i)(token|secret|password|passwd|api[_-]?key)=([^&\s;]+)",
        r"\1=[REDACTED]",
        text,
    )
    return re.sub(r"(?i)(authorization:\s*)(\S+)", r"\1[REDACTED]", redacted)


def observation(
    *,
    target: str,
    port: int,
    check: str,
    status: str,
    evidence: str,
    recommendation: str,
    technique: str = "safe_validation",
    severity_hint: str = "info",
    confidence: float = 0.8,
    request_count: int = 0,
    impact: str = "low",
    repro_steps_safe: list[str] | None = None,
) -> OffensiveValidationObservation:
    redacted = _redact(evidence)
    return OffensiveValidationObservation(
        target=target,
        port=port,
        check=check,
        status=status,
        evidence=redacted,
        redacted_evidence=redacted,
        evidence_hash=hashlib.sha256(redacted.encode("utf-8")).hexdigest(),
        recommendation=recommendation,
        technique=technique,
        severity_hint=severity_hint,
        confidence=confidence,
        request_count=request_count,
        impact=impact,
        repro_steps_safe=repro_steps_safe or [],
    )


def validate_rules_of_engagement(rules: RulesOfEngagement) -> list[str]:
    errors: list[str] = []
    if rules.kill_switch:
        errors.append("kill switch is active")
    if rules.environment == "production" and rules.max_impact_level != "safe":
        errors.append("production only permits safe impact validations")
    if rules.max_impact_level == "moderate" and rules.environment != "lab":
        errors.append("moderate impact is restricted to lab environments")
    allowed = set(rules.allowed_techniques)
    prohibited_overlap = ALWAYS_PROHIBITED.intersection(allowed)
    if prohibited_overlap:
        errors.append(f"prohibited techniques cannot be allowed: {', '.join(sorted(prohibited_overlap))}")
    missing_prohibitions = ALWAYS_PROHIBITED - set(rules.prohibited_techniques)
    if missing_prohibitions:
        errors.append(f"mandatory prohibitions are missing: {', '.join(sorted(missing_prohibitions))}")
    unknown = allowed - KNOWN_TECHNIQUES - ALWAYS_PROHIBITED
    if unknown:
        errors.append(f"unknown techniques cannot be allowed: {', '.join(sorted(unknown))}")
    return errors


def validate_job_profile(job: OffensiveValidationJob, rules: RulesOfEngagement) -> list[str]:
    errors: list[str] = []
    if job.profile != OffensiveValidationProfile.pentest_lab_aggressive:
        return errors
    if rules.environment == "production":
        errors.append("aggressive pentest profile is blocked in production")
    if rules.max_impact_level == "safe":
        errors.append("aggressive pentest profile requires an explicit low or moderate impact allowance")
    missing = AGGRESSIVE_TECHNIQUES - set(rules.allowed_techniques)
    if missing:
        errors.append(f"aggressive pentest techniques are not approved: {', '.join(sorted(missing))}")
    return errors


def build_offensive_validation_plan(job: OffensiveValidationJob, rules: RulesOfEngagement) -> OffensiveValidationPlan:
    target_count = len(job.targets)
    port_count = len({port for port in job.ports if 1 <= port <= 65535})
    web_count = target_count * len({port for port in job.ports if port in WEB_PORTS})
    steps: list[OffensiveValidationPlanStep] = []

    if job.profile in {
        OffensiveValidationProfile.validation_safe,
        OffensiveValidationProfile.exposure_confirmation,
        OffensiveValidationProfile.pentest_lab_aggressive,
    }:
        steps.append(
            OffensiveValidationPlanStep(
                technique="tcp_exposure",
                description="Confirma conectividad TCP sin enviar payloads de protocolo.",
                estimated_requests=target_count * port_count,
                impact="low",
            )
        )
    if job.profile in {
        OffensiveValidationProfile.validation_safe,
        OffensiveValidationProfile.http_control_validation,
        OffensiveValidationProfile.pentest_lab_aggressive,
    }:
        steps.append(
            OffensiveValidationPlanStep(
                technique="http_controls",
                description="Inspecciona estado y cabeceras defensivas mediante peticiones HEAD.",
                estimated_requests=web_count,
                impact="low",
            )
        )
    if job.profile == OffensiveValidationProfile.pentest_lab_aggressive:
        steps.extend(
            [
                OffensiveValidationPlanStep(
                    technique="active_web_crawl",
                    description="Recorre enlaces del mismo origen con profundidad y respuesta limitadas.",
                    estimated_requests=web_count * max(1, 1 + (rules.max_crawl_depth * 3)),
                    impact="low",
                ),
                OffensiveValidationPlanStep(
                    technique="bounded_fuzzing",
                    description="Sondea una allowlist fija de rutas de alto valor usando solo HEAD.",
                    estimated_requests=web_count * len(FUZZ_PATHS),
                    impact="low",
                ),
                OffensiveValidationPlanStep(
                    technique="authz_probe",
                    description="Comprueba si rutas privilegiadas responden sin intentar evadir controles.",
                    estimated_requests=web_count * len(AUTHZ_PATHS),
                    impact="low",
                ),
                OffensiveValidationPlanStep(
                    technique="template_vuln_validation",
                    description="Valida métodos HTTP de riesgo con OPTIONS y plantillas aprobadas.",
                    estimated_requests=web_count,
                    impact="low",
                ),
                OffensiveValidationPlanStep(
                    technique="exposure_chaining",
                    description="Correlaciona localmente las observaciones sin generar tráfico adicional.",
                    estimated_requests=0,
                    impact="none",
                ),
            ]
        )

    estimated = sum(step.estimated_requests for step in steps)
    errors = validate_rules_of_engagement(rules) + validate_job_profile(job, rules)
    warnings = list(errors)
    if estimated > rules.max_requests:
        warnings.append(f"estimated traffic exceeds the budget; execution will stop at {rules.max_requests} requests")
    if job.dry_run:
        warnings.append("dry run is enabled; the plan will not generate network traffic")
    return OffensiveValidationPlan(
        job_id=job.id,
        profile=job.profile,
        environment=rules.environment,
        dry_run=job.dry_run,
        executable=not errors,
        estimated_requests=min(estimated, rules.max_requests),
        request_budget=rules.max_requests,
        rate_limit_rps=rules.rate_limit_rps,
        max_duration_seconds=rules.max_duration_seconds,
        max_crawl_depth=rules.max_crawl_depth,
        steps=steps,
        warnings=warnings,
    )


def tcp_exposure_check(target: str, port: int, timeout: float = 1.5) -> OffensiveValidationObservation:
    try:
        with socket.create_connection((target, port), timeout=timeout):
            sensitive = port in SENSITIVE_PORTS
            detail = f" {SENSITIVE_PORTS[port]}." if sensitive else ""
            return observation(
                target=target,
                port=port,
                check="safe_tcp_exposure_confirmation",
                status="validated",
                evidence=f"{target}:{port}/tcp accepted a connection.{detail}",
                recommendation=(
                    "Confirm business need, restrict source networks, require authentication and monitor access."
                    if sensitive
                    else "Verify the exposed service is expected and covered by the approved baseline."
                ),
                technique="tcp_exposure",
                severity_hint="medium" if sensitive else "info",
                confidence=0.95,
                request_count=1,
                repro_steps_safe=[f"Run an approved TCP connect check against {target}:{port}."],
            )
    except TimeoutError:
        detail = "did not respond before timeout"
    except OSError as exc:
        detail = f"was not reachable: {exc}"
    return observation(
        target=target,
        port=port,
        check="safe_tcp_exposure_confirmation",
        status="not_validated",
        evidence=f"{target}:{port}/tcp {detail}.",
        impact="none",
        recommendation="Confirm firewall and routing expectations from the intended network vantage point.",
        technique="tcp_exposure",
        request_count=1,
    )


def _http_request(
    target: str,
    port: int,
    scheme: str,
    method: str,
    path: str,
    budget: RequestBudget,
    timeout: float = 3.0,
) -> HttpSample:
    budget.before_request()
    connection_class = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    connection = connection_class(target, port=port, timeout=timeout)
    try:
        connection.request(method, path, headers={"User-Agent": "BoundedScan/0.2 authorized-lab-validation"})
        response = connection.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        body = response.read(MAX_RESPONSE_BYTES) if method != "HEAD" else b""
        return HttpSample(path=path, status=response.status, headers=headers, body=body)
    finally:
        connection.close()


def http_control_check(
    target: str,
    port: int,
    scheme: str,
    timeout: float = 3.0,
    budget: RequestBudget | None = None,
) -> list[OffensiveValidationObservation]:
    active_budget = budget or RequestBudget(max_requests=1, max_duration_seconds=10, rate_limit_rps=20)
    try:
        sample = _http_request(target, port, scheme, "HEAD", "/", active_budget, timeout)
    except (OSError, http.client.HTTPException) as exc:
        return [
            observation(
                target=target,
                port=port,
                check="safe_http_control_validation",
                status="error",
                evidence=f"{scheme}://{target}:{port} HEAD check failed: {exc}",
                impact="none",
                recommendation="Validate manually if the endpoint should serve HTTP from this vantage point.",
                technique="http_controls",
                request_count=1,
                confidence=0.6,
            )
        ]

    observations: list[OffensiveValidationObservation] = []
    if scheme == "https" and "strict-transport-security" not in sample.headers:
        observations.append(
            observation(
                target=target,
                port=port,
                check="hsts_absence_validation",
                status="validated",
                evidence=f"{scheme}://{target}:{port} responded {sample.status} without Strict-Transport-Security.",
                recommendation="Enable HSTS where compatible with the service and domain policy.",
                technique="http_controls",
                severity_hint="medium",
                request_count=1,
                repro_steps_safe=[f"Send HEAD / to {scheme}://{target}:{port} and inspect the response headers."],
            )
        )
    if "x-content-type-options" not in sample.headers:
        observations.append(
            observation(
                target=target,
                port=port,
                check="x_content_type_options_absence_validation",
                status="validated",
                evidence=f"{scheme}://{target}:{port} responded {sample.status} without X-Content-Type-Options.",
                recommendation="Add X-Content-Type-Options: nosniff where compatible with the application.",
                technique="http_controls",
                severity_hint="low",
                request_count=1 if not observations else 0,
            )
        )
    if not observations:
        observations.append(
            observation(
                target=target,
                port=port,
                check="safe_http_control_validation",
                status="not_validated",
                evidence=f"{scheme}://{target}:{port} returned the baseline defensive headers checked by this validator.",
                impact="none",
                recommendation="No remediation from this validation alone.",
                technique="http_controls",
                request_count=1,
            )
        )
    return observations


def _same_origin_paths(body: bytes, target: str, port: int, scheme: str, base_path: str) -> list[str]:
    parser = LinkParser()
    try:
        parser.feed(body.decode("utf-8", errors="ignore"))
    except ValueError:
        return []
    origin = f"{scheme}://{target}:{port}"
    paths: list[str] = []
    for link in parser.links:
        parsed = urlsplit(urljoin(origin + base_path, link))
        if parsed.hostname != target or (parsed.port or (443 if parsed.scheme == "https" else 80)) != port:
            continue
        path = parsed.path or "/"
        if path.startswith("/") and path not in paths:
            paths.append(path)
    return paths


def active_web_crawl(
    target: str,
    port: int,
    scheme: str,
    rules: RulesOfEngagement,
    budget: RequestBudget,
) -> list[OffensiveValidationObservation]:
    observations: list[OffensiveValidationObservation] = []
    queue: deque[tuple[str, int]] = deque([("/", 0)])
    visited: set[str] = set()
    exposed_error = False
    directory_listing = False
    while queue and len(visited) < 12:
        path, depth = queue.popleft()
        if path in visited or depth > rules.max_crawl_depth:
            continue
        try:
            sample = _http_request(target, port, scheme, "GET", path, budget)
        except BudgetExceeded:
            break
        except (OSError, http.client.HTTPException):
            continue
        visited.add(path)
        text = sample.body.decode("utf-8", errors="ignore").lower()
        directory_listing = directory_listing or ("index of /" in text and "parent directory" in text)
        exposed_error = exposed_error or any(
            marker in text for marker in ("traceback (most recent call last)", "stack trace:", "debug=true")
        )
        if depth < rules.max_crawl_depth and "text/html" in sample.headers.get("content-type", ""):
            for discovered in _same_origin_paths(sample.body, target, port, scheme, path):
                if discovered not in visited:
                    queue.append((discovered, depth + 1))

    if directory_listing:
        observations.append(
            observation(
                target=target,
                port=port,
                check="directory_listing_exposure",
                status="validated",
                evidence=f"Bounded crawl found a directory listing pattern on {scheme}://{target}:{port}.",
                recommendation="Disable directory listing and explicitly publish only intended resources.",
                technique="active_web_crawl",
                severity_hint="medium",
                confidence=0.9,
                request_count=len(visited),
            )
        )
    if exposed_error:
        observations.append(
            observation(
                target=target,
                port=port,
                check="debug_error_exposure",
                status="validated",
                evidence=f"Bounded crawl observed a stack trace or debug marker on {scheme}://{target}:{port}.",
                recommendation="Disable debug output and return generic error responses outside developer workstations.",
                technique="active_web_crawl",
                severity_hint="medium",
                confidence=0.85,
                request_count=0 if observations else len(visited),
            )
        )
    if not observations:
        observations.append(
            observation(
                target=target,
                port=port,
                check="bounded_crawl_summary",
                status="not_validated",
                evidence=f"Crawled {len(visited)} same-origin paths to depth {rules.max_crawl_depth}; no approved exposure pattern matched.",
                impact="none",
                recommendation="Review discovered routes in the application inventory if broader coverage is required.",
                technique="active_web_crawl",
                request_count=len(visited),
            )
        )
    return observations


def bounded_path_probe(
    target: str,
    port: int,
    scheme: str,
    budget: RequestBudget,
) -> list[OffensiveValidationObservation]:
    observations: list[OffensiveValidationObservation] = []
    for path in FUZZ_PATHS:
        try:
            sample = _http_request(target, port, scheme, "HEAD", path, budget)
        except BudgetExceeded:
            break
        except (OSError, http.client.HTTPException):
            continue
        if 200 <= sample.status < 300:
            severity = "high" if path in {"/.git/HEAD", "/.env"} else "medium"
            observations.append(
                observation(
                    target=target,
                    port=port,
                    check="high_signal_path_exposure",
                    status="validated",
                    evidence=f"{scheme}://{target}:{port}{path} answered HEAD with status {sample.status}; content was not downloaded.",
                    recommendation="Verify the route manually, remove unintended exposure and deny access at the edge.",
                    technique="bounded_fuzzing",
                    severity_hint=severity,
                    confidence=0.68,
                    request_count=1,
                    repro_steps_safe=[f"Send an authorized HEAD request to {scheme}://{target}:{port}{path}."],
                )
            )
    return observations


def authz_surface_probe(
    target: str,
    port: int,
    scheme: str,
    budget: RequestBudget,
) -> list[OffensiveValidationObservation]:
    observations: list[OffensiveValidationObservation] = []
    for path in AUTHZ_PATHS:
        try:
            sample = _http_request(target, port, scheme, "HEAD", path, budget)
        except BudgetExceeded:
            break
        except (OSError, http.client.HTTPException):
            continue
        if sample.status in {200, 204}:
            observations.append(
                observation(
                    target=target,
                    port=port,
                    check="privileged_route_reachability",
                    status="validated",
                    evidence=f"{scheme}://{target}:{port}{path} answered an unauthenticated HEAD request with status {sample.status}; no bypass was attempted.",
                    recommendation="Confirm the route enforces authentication and authorization for actual operations.",
                    technique="authz_probe",
                    severity_hint="medium",
                    confidence=0.55,
                    request_count=1,
                )
            )
    return observations


def risky_method_probe(
    target: str,
    port: int,
    scheme: str,
    budget: RequestBudget,
) -> list[OffensiveValidationObservation]:
    try:
        sample = _http_request(target, port, scheme, "OPTIONS", "/", budget)
    except BudgetExceeded:
        return []
    except (OSError, http.client.HTTPException):
        return []
    allowed = {method.strip().upper() for method in sample.headers.get("allow", "").split(",") if method.strip()}
    risky = allowed.intersection({"TRACE", "PUT", "DELETE"})
    if not risky:
        return []
    return [
        observation(
            target=target,
            port=port,
            check="risky_http_methods_advertised",
            status="validated",
            evidence=f"{scheme}://{target}:{port} advertised risky methods: {', '.join(sorted(risky))}. No state-changing request was sent.",
            recommendation="Disable unnecessary HTTP methods or enforce authentication and route-level authorization.",
            technique="template_vuln_validation",
            severity_hint="medium",
            confidence=0.8,
            request_count=1,
        )
    ]


def exposure_chains(observations: list[OffensiveValidationObservation]) -> list[OffensiveValidationObservation]:
    sensitive_targets = {
        item.target
        for item in observations
        if item.status == "validated" and item.check == "safe_tcp_exposure_confirmation" and item.port in SENSITIVE_PORTS
    }
    authz_targets = {
        item.target for item in observations if item.status == "validated" and item.check == "privileged_route_reachability"
    }
    return [
        observation(
            target=target,
            port=0,
            check="exposure_chain_candidate",
            status="validated",
            evidence="Local correlation found both a reachable sensitive service and an unauthenticated privileged-route response on the same target.",
            recommendation="Prioritize manual validation of network segmentation and route authorization for this target.",
            technique="exposure_chaining",
            severity_hint="high",
            confidence=0.72,
            request_count=0,
            impact="none",
        )
        for target in sorted(sensitive_targets.intersection(authz_targets))
    ]


def run_offensive_validation(job: OffensiveValidationJob, rules: RulesOfEngagement) -> OffensiveValidationResult:
    rule_errors = validate_rules_of_engagement(rules) + validate_job_profile(job, rules)
    if rule_errors:
        blocked = observation(
            target="rules-of-engagement",
            port=0,
            check="rules_of_engagement",
            status="skipped",
            evidence="; ".join(rule_errors),
            impact="none",
            recommendation="Update the rules of engagement before running validation.",
        )
        return OffensiveValidationResult(
            job_id=job.id,
            dry_run=job.dry_run,
            observations=[blocked],
            validated_count=0,
            stopped_reason="rules of engagement rejected the job",
        )

    plan = build_offensive_validation_plan(job, rules)
    if job.dry_run:
        planned = [
            observation(
                target="plan",
                port=0,
                check="dry_run",
                status="skipped",
                evidence=f"Dry run: {step.technique} would use up to {step.estimated_requests} requests. No network validation was executed.",
                impact="none",
                recommendation="Review the plan, authorization window and emergency contact before active execution.",
                technique=step.technique,
            )
            for step in plan.steps
        ]
        return OffensiveValidationResult(
            job_id=job.id,
            dry_run=True,
            observations=planned,
            validated_count=0,
            total_requests=0,
        )

    observations: list[OffensiveValidationObservation] = []
    ports = sorted({port for port in job.ports if 1 <= port <= 65535})
    budget = RequestBudget(
        max_requests=rules.max_requests,
        max_duration_seconds=rules.max_duration_seconds,
        rate_limit_rps=rules.rate_limit_rps,
    )
    try:
        for target in job.targets:
            for port in ports:
                if job.profile in {
                    OffensiveValidationProfile.validation_safe,
                    OffensiveValidationProfile.exposure_confirmation,
                    OffensiveValidationProfile.pentest_lab_aggressive,
                }:
                    budget.before_request()
                    observations.append(tcp_exposure_check(target, port))

                if port not in WEB_PORTS:
                    continue
                scheme = WEB_PORTS[port]
                if job.profile in {
                    OffensiveValidationProfile.validation_safe,
                    OffensiveValidationProfile.http_control_validation,
                    OffensiveValidationProfile.pentest_lab_aggressive,
                }:
                    observations.extend(http_control_check(target, port, scheme, budget=budget))
                if job.profile == OffensiveValidationProfile.pentest_lab_aggressive:
                    observations.extend(active_web_crawl(target, port, scheme, rules, budget))
                    observations.extend(bounded_path_probe(target, port, scheme, budget))
                    observations.extend(authz_surface_probe(target, port, scheme, budget))
                    observations.extend(risky_method_probe(target, port, scheme, budget))
    except BudgetExceeded:
        observations.append(
            observation(
                target="execution-budget",
                port=0,
                check="stop_condition",
                status="skipped",
                evidence=f"Execution stopped: {budget.stopped_reason}.",
                impact="none",
                recommendation="Increase the approved budget only after reviewing the dry-run plan.",
            )
        )

    if job.profile == OffensiveValidationProfile.pentest_lab_aggressive:
        observations.extend(exposure_chains(observations))
    return OffensiveValidationResult(
        job_id=job.id,
        dry_run=False,
        observations=observations,
        validated_count=sum(1 for item in observations if item.status == "validated"),
        total_requests=budget.requests,
        stopped_reason=budget.stopped_reason,
    )
