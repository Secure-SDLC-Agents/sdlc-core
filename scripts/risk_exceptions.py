"""Rules for risk exceptions in .sdlc/exceptions.yaml (control CORE-005).

Shared by sdlc-validate, which reports the problems, and sdlc-gate, which decides from them
whether an exception may accept a risk. The input is an exceptions file that is already valid
against the exceptions schema.

Each exception gets a status:
- `invalid`: it breaks a rule, has expired or names no compensating controls. It accepts
  nothing, and CORE-005 fails.
- `expiring`: valid, but it expires within EXPIRY_WARNING_DAYS. It still accepts its target,
  and CORE-005 fails, so the owner renews it before the gate passes.
- `valid`: it accepts its target.

Errors: a duplicate id, expires_on before approved_on or more than MAX_EXCEPTION_DAYS after it,
approved_on after today, a target control that is not in the catalog, and a target that is one of
the gate's own controls (GATE_CONTROLS), which no exception may accept. Warnings: expired,
expiring soon, no compensating controls.
Python 3.9+, standard library only.
"""
from __future__ import annotations

from datetime import date
from typing import Any, Dict, List, Optional, Set

MAX_EXCEPTION_DAYS = 90
EXPIRY_WARNING_DAYS = 14
# The gate's own controls: accepting one of them would let an exception switch off the checks
# that keep exceptions honest.
GATE_CONTROLS = ("CORE-001", "CORE-002", "CORE-005")


def assess(data: Dict[str, Any], today: date, catalog_ids: Optional[Set[str]]) -> List[Dict[str, Any]]:
    """Return one entry per exception: id, target, expires_on, status, errors, warnings."""
    results: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for index, item in enumerate(data["exceptions"]):
        where = f"/exceptions/{index} ({item['id']})"
        errors: List[str] = []
        warnings: List[str] = []
        if item["id"] in seen:
            errors.append(f"{where}: duplicate id {item['id']}")
        seen.add(item["id"])
        approved = date.fromisoformat(item["approved_on"])
        expires = date.fromisoformat(item["expires_on"])
        if expires < approved:
            errors.append(f"{where}: expires_on {expires} is before approved_on {approved}")
        elif (expires - approved).days > MAX_EXCEPTION_DAYS:
            errors.append(
                f"{where}: lasts {(expires - approved).days} days; the maximum is {MAX_EXCEPTION_DAYS}, "
                "so renew it with a new approval instead"
            )
        if approved > today:
            errors.append(f"{where}: approved_on {approved} is after today ({today})")
        control = item["target"].get("control")
        if control and catalog_ids is not None and control not in catalog_ids:
            errors.append(f"{where}: target control {control} is not in the catalog")
        if control in GATE_CONTROLS:
            errors.append(f"{where}: {control} is one of the gate's own controls and cannot be accepted as a risk")
        expired = expires < today
        if expired:
            warnings.append(f"{where}: expired on {expires}; fix the finding or renew the exception with a new approval")
        elif (expires - today).days <= EXPIRY_WARNING_DAYS:
            warnings.append(f"{where}: expires on {expires}, within {EXPIRY_WARNING_DAYS} days")
        no_compensation = not item.get("compensating_controls")
        if no_compensation:
            warnings.append(f"{where}: no compensating controls (CORE-005 requires them)")
        if errors or expired or no_compensation:
            status = "invalid"
        elif warnings:
            status = "expiring"
        else:
            status = "valid"
        results.append({
            "id": item["id"],
            "target": dict(item["target"]),
            "expires_on": item["expires_on"],
            "status": status,
            "errors": errors,
            "warnings": warnings,
        })
    return results
