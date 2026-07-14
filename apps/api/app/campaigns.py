from __future__ import annotations

import hashlib
import http.client
import json
import re
import time
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from ipaddress import ip_address
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from uuid import UUID

from app.coordination import is_campaign_cancelled, publish_campaign_progress, wait_for_rate_slot
from app.risk import RiskInputs, calculate_risk
from app.schemas import Asset, Evidence, Finding, FindingCreate, ScanJob, ScanProfile, Scope
from app.scope import ScopeRule, is_target_in_scope
from app.secrets import decrypt_secret
from app.store import store
from app.timeutils import utcnow
from app.tooling import SafeToolRunner, crawl_endpoint, discover_subdomains, probe_endpoints, run_nuclei
from app.v1_schemas import (
    Campaign,
    CampaignCreate,
    CampaignEvent,
    CampaignProfile,
    CampaignStage,
    CampaignState,
    CredentialProfile,
    FindingOccurrence,
    StageState,
)
from app.scanner import probe_http, run_scan


STAGE_NAMES = ["scope", "discovery", "probing", "crawl", "templates", "normalization", "intelligence", "reporting"]
TERMINAL_STATES = {CampaignState.cancelled, CampaignState.completed, CampaignState.failed}


@dataclass
class Endpoint:
    url: str
    host: str
    port: int
    scheme: str
    status_code: int | None = None
    title: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    technologies: list[str] = field(default_factory=list)


@dataclass
class RawFinding:
    rule_id: str
    title: str
    description: str
    endpoint: str
    host: str
    severity: str
    evidence: str
    recommendation: str
    confidence: float = 0.8


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "a":
            return
        for key, value in attrs:
            if key == "href" and value:
                self.links.append(value)


@dataclass
class WebForm:
    method: str
    action: str
    input_names: set[str] = field(default_factory=set)


class FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[WebForm] = []
        self.current: WebForm | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        if tag.lower() == "form":
            self.current = WebForm(
                method=values.get("method", "get").upper(),
                action=values.get("action", ""),
            )
            self.forms.append(self.current)
        elif tag.lower() == "input" and self.current is not None and values.get("name"):
            self.current.input_names.add(values["name"].lower())

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self.current = None


_CAMPAIGN_CREDENTIAL = object()
_OBJECT_ID = re.compile(r"^(?:[1-9][0-9]{0,17}|[0-9a-f]{8}-[0-9a-f-]{27,35})$", re.IGNORECASE)
_OBJECT_QUERY_NAMES = {"id", "uid", "user_id", "account_id", "invoice_id", "order_id", "document_id", "record_id"}
_OBJECT_PATH_HINTS = {"api", "account", "accounts", "document", "documents", "invoice", "invoices", "order", "orders", "record", "records", "user", "users"}
_CSRF_TOKEN_HINTS = ("csrf", "xsrf", "authenticity", "requestverificationtoken", "nonce")


@dataclass
class NetworkBudget:
    max_requests: int
    rate_limit_rps: int
    campaign_id: str | None = None
    count: int = 0
    last_request: float = 0.0

    def consume(self) -> bool:
        if self.count >= self.max_requests:
            return False
        coordinated = bool(self.campaign_id and wait_for_rate_slot(self.campaign_id, self.rate_limit_rps))
        if not coordinated:
            delay = (1 / self.rate_limit_rps) - (time.monotonic() - self.last_request)
            if delay > 0:
                time.sleep(delay)
        self.count += 1
        self.last_request = time.monotonic()
        return True


def host_from_target(value: str) -> str:
    candidate = value.strip()
    parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
    return (parsed.hostname or candidate.split(":", 1)[0]).lower().rstrip(".")


def scope_rules(scope: Scope) -> list[ScopeRule]:
    return [ScopeRule(kind=target.kind, value=target.value) for target in scope.targets]


def campaign_is_cancelled(campaign_id: UUID) -> bool:
    if is_campaign_cancelled(str(campaign_id)):
        return True
    campaign = store.campaigns.get(campaign_id)
    return campaign is None or campaign.state in {CampaignState.cancelling, CampaignState.cancelled}


def emit_event(campaign: Campaign, event_type: str, message: str) -> None:
    event = CampaignEvent(
        campaign_id=campaign.id,
        event_type=event_type,
        message=message,
        progress=campaign.progress,
        stage=campaign.current_stage,
    )
    store.campaign_events[event.id] = event


def initialize_campaign_stages(campaign: Campaign) -> None:
    existing = [stage for stage in store.campaign_stages.values() if stage.campaign_id == campaign.id]
    if existing:
        return
    for position, name in enumerate(STAGE_NAMES, start=1):
        stage = CampaignStage(campaign_id=campaign.id, name=name, position=position)
        store.campaign_stages[stage.id] = stage


def _stage(campaign: Campaign, name: str) -> CampaignStage:
    return next(stage for stage in store.campaign_stages.values() if stage.campaign_id == campaign.id and stage.name == name)


def execute_stage(campaign: Campaign, name: str, action):
    if campaign_is_cancelled(campaign.id):
        raise InterruptedError("campaign cancelled")
    stage = _stage(campaign, name)
    stage.state = StageState.running
    stage.started_at = utcnow()
    campaign.current_stage = name
    campaign.progress = max(campaign.progress, int(((stage.position - 1) / len(STAGE_NAMES)) * 100))
    campaign.updated_at = utcnow()
    store.campaign_stages[stage.id] = stage
    store.campaigns[campaign.id] = campaign
    publish_campaign_progress(str(campaign.id), campaign.progress, name, campaign.state.value)
    emit_event(campaign, "stage.started", f"Etapa {name} iniciada")
    try:
        result, item_count, message = action()
        stage.state = StageState.completed
        stage.item_count = item_count
        stage.message = message
        stage.completed_at = utcnow()
        campaign.progress = int((stage.position / len(STAGE_NAMES)) * 100)
        campaign.updated_at = utcnow()
        store.campaign_stages[stage.id] = stage
        store.campaigns[campaign.id] = campaign
        publish_campaign_progress(str(campaign.id), campaign.progress, name, campaign.state.value)
        emit_event(campaign, "stage.completed", message)
        return result
    except InterruptedError:
        stage.state = StageState.cancelled
        stage.message = "Cancelada por el operador"
        stage.completed_at = utcnow()
        store.campaign_stages[stage.id] = stage
        raise
    except Exception as exc:
        stage.state = StageState.failed
        stage.message = str(exc)[:500]
        stage.completed_at = utcnow()
        store.campaign_stages[stage.id] = stage
        raise


def _tool_message(tool: str, available: bool, count: int) -> str:
    return f"{tool}: {count} elementos" if available else f"{tool} no disponible; fallback nativo aplicado"


def _fallback_message(tool: str, available: bool, count: int) -> str:
    if available:
        return f"{tool} sin resultados utilizables; fallback nativo aplicado: {count} elementos"
    return f"{tool} no disponible; fallback nativo aplicado: {count} elementos"


def discover_targets(campaign: Campaign, scope: Scope, runner: SafeToolRunner) -> tuple[list[str], str]:
    rules = scope_rules(scope)
    targets = {host_from_target(target) for target in campaign.targets}
    attempted = False
    tool_used = False
    for target in list(targets):
        try:
            ip_address(target)
            continue
        except ValueError:
            pass
        if "." not in target or campaign.profile == CampaignProfile.web_baseline:
            continue
        attempted = True
        discovered, result = discover_subdomains(target, runner, lambda: campaign_is_cancelled(campaign.id))
        tool_used = tool_used or result.available
        for candidate in discovered[: campaign.max_urls]:
            if is_target_in_scope(candidate, rules):
                targets.add(candidate)
    approved = sorted(target for target in targets if is_target_in_scope(target, rules))
    if not attempted:
        return approved, "subfinder omitido: no aplicable al perfil o a seeds internos"
    return approved, _tool_message("subfinder", tool_used, len(approved))


def _endpoint_from_httpx(item: dict) -> Endpoint | None:
    url = item.get("url") or item.get("input")
    if not isinstance(url, str) or "://" not in url:
        return None
    parsed = urlsplit(url)
    tech = item.get("tech") or item.get("technologies") or []
    if isinstance(tech, str):
        tech = [tech]
    return Endpoint(
        url=url,
        host=parsed.hostname or "",
        port=parsed.port or (443 if parsed.scheme == "https" else 80),
        scheme=parsed.scheme,
        status_code=item.get("status_code"),
        title=item.get("title"),
        technologies=[str(value) for value in tech],
    )


def _explicit_probe_origins(campaign: Campaign) -> dict[str, set[tuple[str, int]]]:
    origins: dict[str, set[tuple[str, int]]] = {}
    for value in campaign.targets:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            continue
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        origins.setdefault(parsed.hostname, set()).add((parsed.scheme, port))
    return origins


def _probe_inputs(targets: list[str], explicit_origins: dict[str, set[tuple[str, int]]]) -> list[str]:
    inputs: list[str] = []
    for target in targets:
        origins = explicit_origins.get(target)
        if not origins:
            inputs.append(target)
            continue
        inputs.extend(f"{scheme}://{target}:{port}" for scheme, port in sorted(origins))
    return inputs


def _endpoint_is_authorized(
    endpoint: Endpoint,
    targets: set[str],
    explicit_origins: dict[str, set[tuple[str, int]]],
) -> bool:
    if endpoint.host not in targets:
        return False
    origins = explicit_origins.get(endpoint.host)
    return not origins or (endpoint.scheme, endpoint.port) in origins


def probe_targets(campaign: Campaign, targets: list[str], runner: SafeToolRunner) -> tuple[list[Endpoint], str]:
    explicit_origins = _explicit_probe_origins(campaign)
    approved_hosts = set(targets)
    external, result = probe_endpoints(
        _probe_inputs(targets, explicit_origins),
        campaign.rate_limit_rps,
        runner,
        lambda: campaign_is_cancelled(campaign.id),
    )
    endpoints = [
        endpoint
        for item in external
        if (endpoint := _endpoint_from_httpx(item)) is not None
        and _endpoint_is_authorized(endpoint, approved_hosts, explicit_origins)
    ]
    if result.available and endpoints:
        return endpoints[: campaign.max_urls], _tool_message("httpx", True, len(endpoints))

    for target in targets:
        origins = explicit_origins.get(target)
        if origins:
            for scheme, port in sorted(origins):
                observation = probe_http(target, port, scheme)
                if observation.error:
                    continue
                endpoints.append(
                    Endpoint(
                        url=f"{scheme}://{target}:{port}",
                        host=target,
                        port=port,
                        scheme=scheme,
                        status_code=observation.status_code,
                        title=observation.title,
                        headers=observation.headers,
                        technologies=[observation.server] if observation.server else [],
                    )
                )
            continue
        scan_job = ScanJob(
            scope_id=campaign.scope_id,
            requested_by="campaign-worker",
            targets=[target],
            scan_profile=ScanProfile.fingerprint_only,
            approval_ref=f"campaign:{campaign.id}",
            ports=[80, 443],
        )
        scan = run_scan(scan_job)
        for result_item in scan.results:
            for http_observation in result_item.http:
                if http_observation.error:
                    continue
                url = f"{http_observation.scheme}://{target}:{http_observation.port}"
                endpoints.append(
                    Endpoint(
                        url=url,
                        host=target,
                        port=http_observation.port,
                        scheme=http_observation.scheme,
                        status_code=http_observation.status_code,
                        title=http_observation.title,
                        headers=http_observation.headers,
                        technologies=[http_observation.server] if http_observation.server else [],
                    )
                )
    return endpoints[: campaign.max_urls], _fallback_message("httpx", result.available, len(endpoints))


def _credential_profile(profile_id: UUID | None, host: str) -> CredentialProfile | None:
    if profile_id is None:
        return None
    profile: CredentialProfile | None = store.credential_profiles.get(profile_id)
    if profile is None or profile.allowed_host.lower() != host.lower():
        return None
    return profile


def differential_credentials_error(campaign: Campaign | CampaignCreate) -> str | None:
    comparison_id = campaign.comparison_credential_profile_id
    primary_id = campaign.credential_profile_id
    if comparison_id is None:
        return None
    if primary_id is None:
        return "comparison credential requires a primary credential"
    if primary_id == comparison_id:
        return "primary and comparison credentials must be different"
    primary = store.credential_profiles.get(primary_id)
    comparison = store.credential_profiles.get(comparison_id)
    if primary is None or comparison is None:
        return "both credential profiles must exist"
    if primary.allowed_host.lower() != comparison.allowed_host.lower():
        return "credential profiles must be restricted to the same host"
    return None


def _credential_headers(
    campaign: Campaign,
    host: str,
    credential_profile_id: UUID | None | object = _CAMPAIGN_CREDENTIAL,
) -> dict[str, str]:
    profile_id = campaign.credential_profile_id if credential_profile_id is _CAMPAIGN_CREDENTIAL else credential_profile_id
    if not isinstance(profile_id, UUID):
        return {}
    profile = _credential_profile(profile_id, host)
    if profile is None:
        return {}
    secret = decrypt_secret(profile.encrypted_secret)
    if profile.kind == "cookie":
        return {"Cookie": secret}
    return {profile.header_name or "Authorization": secret}


def safe_http_request(
    url: str,
    method: str,
    budget: NetworkBudget,
    campaign: Campaign,
    path: str | None = None,
    credential_profile_id: UUID | None | object = _CAMPAIGN_CREDENTIAL,
) -> tuple[int, dict[str, str], bytes] | None:
    if method not in {"GET", "HEAD", "OPTIONS"} or not budget.consume():
        return None
    parsed = urlsplit(url)
    request_path = path or parsed.path or "/"
    if path is None and parsed.query:
        request_path = f"{request_path}?{parsed.query}"
    connection_class = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(parsed.hostname, parsed.port, timeout=3)
    headers = {"User-Agent": "BoundedScan/1.0 authorized non-destructive campaign"}
    headers.update(_credential_headers(campaign, parsed.hostname or "", credential_profile_id))
    try:
        connection.request(method, request_path, headers=headers)
        response = connection.getresponse()
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        body = response.read(64 * 1024) if method == "GET" else b""
        return response.status, response_headers, body
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def crawl_endpoints(
    campaign: Campaign,
    endpoints: list[Endpoint],
    runner: SafeToolRunner,
    budget: NetworkBudget,
) -> tuple[list[str], str]:
    if campaign.profile == CampaignProfile.web_baseline or campaign.max_crawl_depth == 0:
        return [endpoint.url for endpoint in endpoints], "Crawl omitido por el perfil baseline"
    urls: list[str] = []
    external_available = False
    for endpoint in endpoints:
        discovered, result = crawl_endpoint(
            endpoint.url,
            campaign.max_crawl_depth,
            campaign.rate_limit_rps,
            runner,
            lambda: campaign_is_cancelled(campaign.id),
        )
        external_available = external_available or result.available
        origin = urlsplit(endpoint.url)
        for candidate in discovered:
            parsed = urlsplit(candidate)
            if parsed.hostname == origin.hostname and candidate not in urls:
                urls.append(candidate)
        if len(urls) >= campaign.max_urls:
            break
    if external_available and urls:
        return urls[: campaign.max_urls], _tool_message("katana", True, len(urls))

    for endpoint in endpoints:
        queue: deque[tuple[str, int]] = deque([("/", 0)])
        visited: set[str] = set()
        while queue and len(urls) < campaign.max_urls:
            path, depth = queue.popleft()
            if path in visited or depth > campaign.max_crawl_depth:
                continue
            sample = safe_http_request(endpoint.url, "GET", budget, campaign, path)
            if sample is None:
                continue
            _, headers, body = sample
            visited.add(path)
            absolute = urljoin(endpoint.url + "/", path)
            if absolute not in urls:
                urls.append(absolute)
            if depth >= campaign.max_crawl_depth or "html" not in headers.get("content-type", "").lower():
                continue
            parser = LinkParser()
            parser.feed(body.decode("utf-8", errors="ignore"))
            for link in parser.links:
                candidate = urlsplit(urljoin(absolute, link))
                if candidate.hostname == endpoint.host:
                    candidate_path = candidate.path or "/"
                    if candidate.query:
                        candidate_path = f"{candidate_path}?{candidate.query}"
                    queue.append((candidate_path, depth + 1))
    return urls[: campaign.max_urls], _fallback_message("katana", external_available, len(urls))


def _header_findings(endpoint: Endpoint) -> list[RawFinding]:
    findings: list[RawFinding] = []
    headers = {key.lower(): value for key, value in endpoint.headers.items()}
    checks = [
        ("http.x_content_type_options", "Falta X-Content-Type-Options", "x-content-type-options", "low"),
        ("http.content_security_policy", "Falta Content-Security-Policy", "content-security-policy", "medium"),
    ]
    if endpoint.scheme == "https":
        checks.append(("http.hsts", "Falta Strict-Transport-Security", "strict-transport-security", "medium"))
    for rule_id, title, header, severity in checks:
        if header not in headers:
            findings.append(
                RawFinding(
                    rule_id=rule_id,
                    title=title,
                    description=f"El endpoint no presentó la cabecera defensiva {header}.",
                    endpoint=endpoint.url,
                    host=endpoint.host,
                    severity=severity,
                    evidence=f"{endpoint.url} status={endpoint.status_code}; missing={header}",
                    recommendation=f"Configurar {header} conforme al baseline de la aplicación.",
                    confidence=0.92,
                )
            )
    if headers.get("server"):
        findings.append(
            RawFinding(
                rule_id="http.server_banner",
                title="Banner de servidor expuesto",
                description="La respuesta publica información del servidor mediante la cabecera Server.",
                endpoint=endpoint.url,
                host=endpoint.host,
                severity="low",
                evidence=f"{endpoint.url} server={headers['server']}",
                recommendation="Reducir o eliminar el banner cuando no sea necesario.",
                confidence=0.95,
            )
        )
    return findings


def native_template_findings(campaign: Campaign, endpoints: list[Endpoint], budget: NetworkBudget) -> list[RawFinding]:
    findings: list[RawFinding] = []
    approved_paths = {
        "/.git/HEAD": ("web.git_head", "Repositorio Git potencialmente expuesto", "high"),
        "/.env": ("web.env_file", "Ruta de entorno potencialmente expuesta", "high"),
        "/debug": ("web.debug", "Endpoint de depuración accesible", "medium"),
        "/admin": ("web.admin", "Ruta administrativa accesible", "medium"),
        "/server-status": ("web.server_status", "Estado del servidor accesible", "medium"),
        "/actuator": ("web.actuator", "Actuator accesible", "medium"),
    }
    for endpoint in endpoints:
        findings.extend(_header_findings(endpoint))
        if campaign.profile == CampaignProfile.web_baseline:
            continue
        for path, (rule_id, title, severity) in approved_paths.items():
            sample = safe_http_request(endpoint.url, "HEAD", budget, campaign, path)
            if sample and 200 <= sample[0] < 300:
                findings.append(
                    RawFinding(
                        rule_id=rule_id,
                        title=title,
                        description="Una ruta de alto valor respondió a una petición HEAD no autenticada.",
                        endpoint=f"{endpoint.url}{path}",
                        host=endpoint.host,
                        severity=severity,
                        evidence=f"HEAD {endpoint.url}{path} status={sample[0]}; content not downloaded",
                        recommendation="Validar la ruta, retirar la exposición y aplicar control de acceso en el borde.",
                        confidence=0.72,
                    )
                )
        options = safe_http_request(endpoint.url, "OPTIONS", budget, campaign, "/")
        if options:
            allowed = {method.strip().upper() for method in options[1].get("allow", "").split(",")}
            risky = allowed.intersection({"TRACE", "PUT", "DELETE"})
            if risky:
                findings.append(
                    RawFinding(
                        rule_id="http.risky_methods",
                        title="Métodos HTTP de riesgo anunciados",
                        description="El servidor anuncia métodos que deben revisarse; no se ejecutó ningún método con cambios de estado.",
                        endpoint=endpoint.url,
                        host=endpoint.host,
                        severity="medium",
                        evidence=f"OPTIONS {endpoint.url} allow={','.join(sorted(risky))}",
                        recommendation="Deshabilitar métodos innecesarios o exigir autorización por ruta.",
                        confidence=0.85,
                    )
                )
    return findings


def _endpoint_for_url(url: str, endpoints: list[Endpoint]) -> Endpoint | None:
    parsed = urlsplit(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return next(
        (
            endpoint
            for endpoint in endpoints
            if endpoint.host == parsed.hostname and endpoint.scheme == parsed.scheme and endpoint.port == port
        ),
        None,
    )


def _authorized_crawled_urls(crawled_urls: list[str], endpoints: list[Endpoint], limit: int) -> list[str]:
    result: list[str] = []
    for url in crawled_urls:
        if url in result or _endpoint_for_url(url, endpoints) is None:
            continue
        result.append(url)
        if len(result) >= limit:
            break
    return result


def _xss_canary_findings(campaign: Campaign, urls: list[str], budget: NetworkBudget, max_parameters: int = 12) -> list[RawFinding]:
    findings: list[RawFinding] = []
    tested = 0
    for url in urls:
        if campaign_is_cancelled(campaign.id):
            raise InterruptedError("campaign cancelled")
        parsed = urlsplit(url)
        parameters = parse_qsl(parsed.query, keep_blank_values=True)
        for index, (name, _) in enumerate(parameters):
            if tested >= max_parameters:
                return findings
            token = hashlib.sha256(f"{campaign.id}:{url}:{name}:{index}".encode()).hexdigest()[:12]
            canary = f'<boundedscan-xss-canary data-boundedscan="{token}">{token}</boundedscan-xss-canary>'
            mutated = list(parameters)
            mutated[index] = (name, canary)
            candidate = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", urlencode(mutated), ""))
            tested += 1
            sample = safe_http_request(candidate, "GET", budget, campaign)
            if sample is None or not 200 <= sample[0] < 400:
                continue
            if "html" not in sample[1].get("content-type", "").lower():
                continue
            if canary not in sample[2].decode("utf-8", errors="ignore"):
                continue
            findings.append(
                RawFinding(
                    rule_id="web.xss.reflected_html_canary",
                    title="Reflexión HTML potencialmente ejecutable",
                    description="Un canario HTML inerte se reflejó sin codificación contextual. No se ejecutó JavaScript.",
                    endpoint=url,
                    host=parsed.hostname or "",
                    severity="medium",
                    evidence=f"parameter={name}; marker={token}; status={sample[0]}; raw_html_canary_reflected=true",
                    recommendation="Aplicar codificación de salida según el contexto y una Content-Security-Policy restrictiva.",
                    confidence=0.9,
                )
            )
    return findings


def _csrf_form_findings(campaign: Campaign, samples: dict[str, tuple[int, dict[str, str], bytes]]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    seen: set[tuple[str, str, str]] = set()
    for url, (status, headers, body) in samples.items():
        if not 200 <= status < 400 or "html" not in headers.get("content-type", "").lower():
            continue
        parser = FormParser()
        parser.feed(body.decode("utf-8", errors="ignore"))
        source = urlsplit(url)
        session_context = "set-cookie" in headers or bool(_credential_headers(campaign, source.hostname or ""))
        for form in parser.forms:
            if form.method not in {"POST", "PUT", "PATCH", "DELETE"}:
                continue
            if any(any(hint in name for hint in _CSRF_TOKEN_HINTS) for name in form.input_names):
                continue
            action_url = urljoin(url, form.action or source.path or "/")
            action = urlsplit(action_url)
            source_port = source.port or (443 if source.scheme == "https" else 80)
            action_port = action.port or (443 if action.scheme == "https" else 80)
            if (action.scheme, action.hostname, action_port) != (source.scheme, source.hostname, source_port):
                continue
            key = (url, form.method, action.path)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                RawFinding(
                    rule_id="web.csrf.missing_form_token",
                    title="Protección CSRF no observable en formulario",
                    description="Se observó un formulario con cambio de estado sin un campo anti-CSRF reconocible. La comprobación fue pasiva y no envió el formulario.",
                    endpoint=action_url,
                    host=source.hostname or "",
                    severity="medium" if session_context else "low",
                    evidence=f"source={source.path or '/'}; method={form.method}; action={action.path}; token_field_observed=false; session_context={str(session_context).lower()}",
                    recommendation="Exigir un token ligado a la sesión y validar Origin en peticiones con cambios de estado.",
                    confidence=0.72 if session_context else 0.4,
                )
            )
    return findings


def _object_reference(url: str) -> str | None:
    parsed = urlsplit(url)
    segments = [segment for segment in parsed.path.lower().split("/") if segment]
    for index, segment in enumerate(segments):
        if _OBJECT_ID.fullmatch(segment) and (set(segments[:index]) & _OBJECT_PATH_HINTS):
            return f"path-segment:{index + 1}"
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        if name.lower() in _OBJECT_QUERY_NAMES and _OBJECT_ID.fullmatch(value):
            return f"query-parameter:{name.lower()}"
    return None


def _idor_findings(campaign: Campaign, samples: dict[str, tuple[int, dict[str, str], bytes]], budget: NetworkBudget) -> list[RawFinding]:
    findings: list[RawFinding] = []
    comparison_id = campaign.comparison_credential_profile_id
    for url, primary in samples.items():
        reference = _object_reference(url)
        if reference is None or not 200 <= primary[0] < 300 or not primary[2]:
            continue
        parsed = urlsplit(url)
        content_type = primary[1].get("content-type", "").lower()
        if "json" not in content_type and not (set(parsed.path.lower().split("/")) & _OBJECT_PATH_HINTS):
            continue
        if comparison_id is None:
            findings.append(
                RawFinding(
                    rule_id="web.idor.object_reference_candidate",
                    title="Referencia directa a objeto para revisión",
                    description="Se observó un identificador de objeto en una respuesta accesible. Sin una segunda identidad no se puede confirmar un fallo de autorización.",
                    endpoint=url,
                    host=parsed.hostname or "",
                    severity="low",
                    evidence=f"reference={reference}; status={primary[0]}; content_type={content_type or 'unknown'}; differential_auth=false",
                    recommendation="Validar autorización a nivel de objeto con dos identidades de prueba de distinto propietario.",
                    confidence=0.35,
                )
            )
            continue
        if _credential_profile(campaign.credential_profile_id, parsed.hostname or "") is None:
            continue
        if _credential_profile(comparison_id, parsed.hostname or "") is None:
            continue
        comparison = safe_http_request(url, "GET", budget, campaign, credential_profile_id=comparison_id)
        if comparison is None or not 200 <= comparison[0] < 300 or not comparison[2] or primary[2] != comparison[2]:
            continue
        digest = hashlib.sha256(primary[2]).hexdigest()[:16]
        findings.append(
            RawFinding(
                rule_id="web.idor.cross_identity_same_object",
                title="Posible autorización de objeto inconsistente",
                description="Dos perfiles de credenciales distintos recibieron la misma representación del objeto. No se modificaron identificadores ni se realizaron cambios de estado.",
                endpoint=url,
                host=parsed.hostname or "",
                severity="medium",
                evidence=f"reference={reference}; primary_status={primary[0]}; comparison_status={comparison[0]}; identical_body_hash={digest}; body_bytes={len(primary[2])}",
                recommendation="Comprobar la propiedad del objeto en el servidor para cada solicitud y denegar accesos entre identidades.",
                confidence=0.72,
            )
        )
    return findings


def generic_web_findings(campaign: Campaign, endpoints: list[Endpoint], crawled_urls: list[str], budget: NetworkBudget) -> list[RawFinding]:
    urls = _authorized_crawled_urls(crawled_urls or [endpoint.url for endpoint in endpoints], endpoints, min(campaign.max_urls, 50))
    findings = _xss_canary_findings(campaign, urls, budget)
    samples: dict[str, tuple[int, dict[str, str], bytes]] = {}
    for url in urls:
        if campaign_is_cancelled(campaign.id):
            raise InterruptedError("campaign cancelled")
        sample = safe_http_request(url, "GET", budget, campaign)
        if sample is not None:
            samples[url] = sample
    findings.extend(_csrf_form_findings(campaign, samples))
    findings.extend(_idor_findings(campaign, samples, budget))
    return findings


def template_findings(
    campaign: Campaign,
    endpoints: list[Endpoint],
    crawled_urls: list[str],
    runner: SafeToolRunner,
    budget: NetworkBudget,
) -> tuple[list[RawFinding], str]:
    findings = native_template_findings(campaign, endpoints, budget)
    if campaign.profile == CampaignProfile.web_baseline:
        return findings, f"Validadores nativos: {len(findings)} señales"
    findings.extend(generic_web_findings(campaign, endpoints, crawled_urls, budget))
    raw_nuclei, result = run_nuclei(crawled_urls or [endpoint.url for endpoint in endpoints], campaign.rate_limit_rps, runner, lambda: campaign_is_cancelled(campaign.id))
    for item in raw_nuclei:
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        endpoint = str(item.get("matched-at") or item.get("host") or "")
        host = host_from_target(endpoint)
        findings.append(
            RawFinding(
                rule_id=f"nuclei.{item.get('template-id', 'approved-template')}",
                title=str(info.get("name") or item.get("template-id") or "Nuclei finding"),
                description=str(info.get("description") or "Coincidencia de una plantilla Nuclei aprobada."),
                endpoint=endpoint,
                host=host,
                severity=str(info.get("severity") or "medium").lower(),
                evidence=json.dumps({"matcher": item.get("matcher-name"), "matched_at": endpoint}, sort_keys=True),
                recommendation=str(info.get("remediation") or "Revisar la evidencia y aplicar la remediación del componente."),
                confidence=0.9,
            )
        )
    return findings, f"Validadores nativos y Nuclei: {len(findings)} señales; nuclei_available={result.available}"


def _asset_for(campaign: Campaign, endpoint: Endpoint | None, host: str) -> Asset:
    existing = next(
        (asset for asset in store.assets.values() if asset.scope_id == campaign.scope_id and asset.value == host),
        None,
    )
    if existing is None:
        existing = Asset(
            type="domain",
            value=host,
            scope_id=campaign.scope_id,
            owner="campaign-discovery",
            business_criticality="medium",
            environment=campaign.environment if campaign.environment in {"staging", "production"} else "dev",
        )
    if endpoint:
        if endpoint.url not in existing.endpoints:
            existing.endpoints.append(endpoint.url)
        existing.technologies = sorted(set(existing.technologies + endpoint.technologies))
    existing.last_seen_at = utcnow()
    store.assets[existing.id] = existing
    return existing


def _risk_inputs(severity: str, confidence: float) -> RiskInputs:
    values = {
        "info": (0.0, 0.1),
        "low": (3.1, 0.25),
        "medium": (5.3, 0.45),
        "high": (7.5, 0.7),
        "critical": (9.5, 0.9),
    }
    cvss, impact = values.get(severity, values["medium"])
    return RiskInputs(
        cvss=cvss,
        epss=0,
        kev_listed=False,
        public_exposure=True,
        asset_criticality=0.6,
        patch_available=False,
        vulnerability_age_days=0,
        confidence=confidence,
        evidence_quality=0.85,
        business_impact=impact,
    )


def normalize_findings(campaign: Campaign, endpoints: list[Endpoint], raw_findings: list[RawFinding]) -> tuple[int, set[str]]:
    endpoint_map = {endpoint.host: endpoint for endpoint in endpoints}
    seen: set[str] = set()
    created = 0
    for raw in raw_findings:
        asset = _asset_for(campaign, endpoint_map.get(raw.host), raw.host)
        canonical = json.dumps(
            {"rule": raw.rule_id, "asset": str(asset.id), "endpoint": raw.endpoint, "evidence": raw.evidence},
            sort_keys=True,
            separators=(",", ":"),
        )
        fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        seen.add(fingerprint)
        existing = next((finding for finding in store.findings.values() if finding.fingerprint == fingerprint), None)
        if existing:
            existing.last_seen_at = utcnow()
            existing.occurrence_count += 1
            existing.clean_runs = 0
            if existing.status in {"resolved", "pending_verification"}:
                existing.status = "open"
            store.findings[existing.id] = existing
            finding = existing
        else:
            risk_inputs = _risk_inputs(raw.severity, raw.confidence)
            payload = FindingCreate(
                asset_id=asset.id,
                title=raw.title,
                description=raw.description,
                evidence=Evidence(source=raw.rule_id, observed_value=raw.evidence, redaction_level="partial"),
                risk_inputs=risk_inputs,
            )
            finding = Finding(
                **payload.model_dump(),
                risk=calculate_risk(risk_inputs),
                rule_id=raw.rule_id,
                endpoint=raw.endpoint,
                fingerprint=fingerprint,
                campaign_id=campaign.id,
            )
            store.findings[finding.id] = finding
            created += 1
        occurrence = FindingOccurrence(
            finding_id=finding.id,
            campaign_id=campaign.id,
            evidence_hash=hashlib.sha256(raw.evidence.encode("utf-8")).hexdigest(),
        )
        store.finding_occurrences[occurrence.id] = occurrence

    covered_assets = {asset.id for asset in store.assets.values() if asset.scope_id == campaign.scope_id and asset.value in {item.host for item in endpoints}}
    for finding in store.findings.values():
        if finding.asset_id not in covered_assets or not finding.fingerprint or finding.fingerprint in seen:
            continue
        if finding.status in {"accepted_risk", "false_positive"}:
            continue
        finding.clean_runs += 1
        finding.status = "resolved" if finding.clean_runs >= 2 else "pending_verification"
        store.findings[finding.id] = finding
    return created, seen


def run_campaign_pipeline(campaign_id: str | UUID) -> Campaign:
    campaign = store.campaigns.get(UUID(str(campaign_id)))
    if campaign is None:
        raise ValueError("campaign not found")
    initialize_campaign_stages(campaign)
    campaign.state = CampaignState.running
    campaign.started_at = utcnow()
    campaign.last_run_at = utcnow()
    campaign.error = None
    store.campaigns[campaign.id] = campaign
    publish_campaign_progress(str(campaign.id), campaign.progress, "starting", campaign.state.value)
    emit_event(campaign, "campaign.started", "Campaña iniciada")
    runner = SafeToolRunner()
    budget = NetworkBudget(campaign.max_requests, campaign.rate_limit_rps, str(campaign.id))
    try:
        scope = execute_stage(
            campaign,
            "scope",
            lambda: _validate_campaign_scope(campaign),
        )
        targets = execute_stage(
            campaign,
            "discovery",
            lambda: _stage_result(discover_targets(campaign, scope, runner)),
        )
        endpoints = execute_stage(
            campaign,
            "probing",
            lambda: _stage_result(probe_targets(campaign, targets, runner)),
        )
        campaign.endpoints_discovered = len(endpoints)
        store.campaigns[campaign.id] = campaign
        crawled = execute_stage(
            campaign,
            "crawl",
            lambda: _stage_result(crawl_endpoints(campaign, endpoints, runner, budget)),
        )
        raw_findings = execute_stage(
            campaign,
            "templates",
            lambda: _stage_result(template_findings(campaign, endpoints, crawled, runner, budget)),
        )
        normalized = execute_stage(
            campaign,
            "normalization",
            lambda: _normalize_stage(campaign, endpoints, raw_findings),
        )
        campaign.findings_created = normalized
        execute_stage(campaign, "intelligence", _intelligence_stage)
        execute_stage(campaign, "reporting", lambda: _reporting_stage(campaign))
        campaign.state = CampaignState.completed
        campaign.progress = 100
        campaign.completed_at = utcnow()
        campaign.updated_at = utcnow()
        store.campaigns[campaign.id] = campaign
        publish_campaign_progress(str(campaign.id), 100, "completed", campaign.state.value)
        emit_event(campaign, "campaign.completed", f"Campaña completada con {campaign.findings_created} findings nuevos")
    except InterruptedError:
        campaign.state = CampaignState.cancelled
        campaign.completed_at = utcnow()
        campaign.updated_at = utcnow()
        store.campaigns[campaign.id] = campaign
        publish_campaign_progress(str(campaign.id), campaign.progress, "cancelled", campaign.state.value)
        emit_event(campaign, "campaign.cancelled", "Campaña cancelada")
    except Exception as exc:
        campaign.state = CampaignState.failed
        campaign.error = str(exc)[:1_000]
        campaign.completed_at = utcnow()
        campaign.updated_at = utcnow()
        store.campaigns[campaign.id] = campaign
        publish_campaign_progress(str(campaign.id), campaign.progress, "failed", campaign.state.value)
        emit_event(campaign, "campaign.failed", campaign.error)
    return campaign


def _validate_campaign_scope(campaign: Campaign) -> tuple[Scope, int, str]:
    scope = store.scopes.get(campaign.scope_id)
    if scope is None or scope.state.value != "approved":
        raise ValueError("scope is not approved")
    rules = scope_rules(scope)
    invalid = [target for target in campaign.targets if not is_target_in_scope(host_from_target(target), rules)]
    if invalid:
        raise ValueError(f"targets outside approved scope: {', '.join(invalid)}")
    credential_error = differential_credentials_error(campaign)
    if credential_error:
        raise ValueError(credential_error)
    if campaign.profile == CampaignProfile.pentest_lab_aggressive and campaign.environment == "production":
        raise ValueError("pentest_lab_aggressive is blocked in production")
    if campaign.profile == CampaignProfile.pentest_lab_aggressive:
        engagement = store.engagements.get(campaign.engagement_id) if campaign.engagement_id else None
        if engagement is None or engagement.state != "approved" or engagement.scope_id != campaign.scope_id:
            raise ValueError("approved engagement required for aggressive campaign")
        if engagement.rules.kill_switch or engagement.rules.environment == "production":
            raise ValueError("engagement rules block aggressive execution")
    return scope, len(campaign.targets), "Scope, entorno y targets revalidados"


def _stage_result(result: tuple[list, str]) -> tuple[list, int, str]:
    values, message = result
    return values, len(values), message


def _normalize_stage(campaign: Campaign, endpoints: list[Endpoint], findings: list[RawFinding]) -> tuple[int, int, str]:
    created, seen = normalize_findings(campaign, endpoints, findings)
    return created, len(seen), f"{len(seen)} señales deduplicadas; {created} findings nuevos"


def _intelligence_stage() -> tuple[dict, int, str]:
    from app.intel import sync_intelligence

    result = sync_intelligence()
    return result, int(result.get("findings_updated", 0)), f"Inteligencia: {result.get('status')}"


def _reporting_stage(campaign: Campaign) -> tuple[object, int, str]:
    from app.reporting import generate_report
    from app.v1_schemas import ReportCreate, ReportFormat

    report = generate_report(
        ReportCreate(campaign_id=campaign.id, format=ReportFormat.html, audience="technical"),
        campaign.created_by,
    )
    return report, 1, "Informe técnico HTML generado"
