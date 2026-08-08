"""
Insecure Direct Object Reference (IDOR) / broken URL-based access
control scanner.

Given an authenticated session and a resource-ID URL pattern the caller
is authorized to test, this walks a numeric ID range and flags any
response that returns data the current session should not be able to
see — i.e. objects not owned by / linked to the authenticated identity.
"""
from dataclasses import dataclass
from typing import Callable, List, Optional

import requests


@dataclass
class IDORFinding:
    resource_id: int
    url: str
    status_code: int
    accessible: bool
    note: str = ""


def scan_resource_ids(
    url_template: str,
    id_range: range,
    session: Optional[requests.Session] = None,
    ownership_check: Optional[Callable[[dict], bool]] = None,
) -> List[IDORFinding]:
    """
    url_template: e.g. "http://localhost:5000/api/orders/{id}"
    id_range: IDs to probe, e.g. range(1, 20)
    session: an authenticated requests.Session for the LOW-privilege test
             account. Only test against systems you own or are
             authorized to assess.
    ownership_check: optional callable(json_body) -> bool; return False
        to flag the record as unexpectedly accessible. If omitted, any
        HTTP 200 response is flagged for manual review.
    """
    client = session or requests.Session()
    findings: List[IDORFinding] = []

    for resource_id in id_range:
        url = url_template.format(id=resource_id)
        try:
            response = client.get(url, timeout=5)
        except requests.RequestException as exc:
            findings.append(
                IDORFinding(resource_id, url, 0, False, note=f"request failed: {exc}")
            )
            continue

        accessible = response.status_code == 200
        note = ""
        if accessible and ownership_check is not None:
            try:
                accessible = not ownership_check(response.json())
                note = "failed ownership check" if accessible else "owned by tester"
            except ValueError:
                note = "non-JSON response"

        findings.append(
            IDORFinding(resource_id, url, response.status_code, accessible, note=note)
        )

    return findings


def flagged_only(findings: List[IDORFinding]) -> List[IDORFinding]:
    return [f for f in findings if f.accessible]
