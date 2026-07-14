from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address, ip_network


@dataclass(frozen=True)
class ScopeRule:
    kind: str
    value: str


def normalize_domain(value: str) -> str:
    normalized = value.strip().lower().rstrip(".")
    if not normalized:
        raise ValueError("domain cannot be empty")
    return normalized


def target_matches_domain(target: str, domain: str) -> bool:
    target_domain = normalize_domain(target)
    scope_domain = normalize_domain(domain)
    return target_domain == scope_domain or target_domain.endswith(f".{scope_domain}")


def target_matches_cidr(target: str, cidr: str) -> bool:
    try:
        return ip_address(target.strip()) in ip_network(cidr.strip(), strict=False)
    except ValueError:
        return False


def infer_target_kind(target: str) -> str:
    try:
        ip_address(target.strip())
        return "ip"
    except ValueError:
        return "domain"


def is_target_in_scope(target: str, rules: list[ScopeRule]) -> bool:
    target_kind = infer_target_kind(target)
    for rule in rules:
        if rule.kind == "domain" and target_kind == "domain":
            if target_matches_domain(target, rule.value):
                return True
        if rule.kind == "cidr" and target_kind == "ip":
            if target_matches_cidr(target, rule.value):
                return True
    return False


def validate_targets_in_scope(targets: list[str], rules: list[ScopeRule]) -> list[str]:
    return [target for target in targets if not is_target_in_scope(target, rules)]

