"""
Integration tests that spin up the deliberately-vulnerable demo app in a
background thread and confirm both scanners correctly flag its known
vulnerabilities.
"""
import threading
import time

import pytest

from vulnerable_demo.app import app as demo_app
from authguard.timing_scanner import scan_usernames
from authguard.idor_scanner import scan_resource_ids, flagged_only

BASE_URL = "http://127.0.0.1:5057"


@pytest.fixture(scope="module", autouse=True)
def live_demo_server():
    server = threading.Thread(
        target=lambda: demo_app.run(port=5057, use_reloader=False), daemon=True
    )
    server.start()
    time.sleep(1)
    yield


def test_timing_scan_flags_real_usernames():
    results = scan_usernames(
        f"{BASE_URL}/api/login",
        candidates=["haidy", "admin", "not-a-real-user"],
        samples=5,
    )
    flagged = {r.username for r in results if r.likely_valid}
    assert "haidy" in flagged
    assert "admin" in flagged
    assert "not-a-real-user" not in flagged


def test_idor_scan_flags_cross_account_access():
    findings = scan_resource_ids(f"{BASE_URL}/api/orders/{{id}}", range(1, 4))
    flagged = flagged_only(findings)
    flagged_ids = {f.resource_id for f in flagged}
    assert {1, 2, 3}.issubset(flagged_ids)
