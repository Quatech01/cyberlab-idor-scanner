import json
import subprocess
import sys
import time

import httpx
import pytest

sys.path.insert(0, "..")
from server.main import start

BASE_URL = None
_server = None

ALICE_HEADERS = {"Authorization": "Bearer token-alice"}
BOB_HEADERS = {"Authorization": "Bearer token-bob"}
CAROL_HEADERS = {"Authorization": "Bearer token-carol"}


@pytest.fixture(scope="session", autouse=True)
def run_server():
    global BASE_URL, _server
    port = 3456
    BASE_URL = f"http://127.0.0.1:{port}"
    _server = start(port)
    yield
    _server.should_exit = True


# ---------------------------------------------------------------------------
# Group 1 — Server health
# ---------------------------------------------------------------------------

def test_health_status_200():
    r = httpx.get(f"{BASE_URL}/health")
    assert r.status_code == 200


def test_health_body():
    r = httpx.get(f"{BASE_URL}/health")
    assert r.json()["status"] == "ok"


# ---------------------------------------------------------------------------
# Group 2 — True positives: tool detects vulnerable endpoints
# ---------------------------------------------------------------------------

def _run_tool(target: str) -> dict:
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", target],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, f"Tool exited {result.returncode}: {result.stderr}"
    return json.loads(result.stdout)


def test_tool_detects_profile_idor():
    output = _run_tool(BASE_URL)
    endpoints = [f["endpoint"] for f in output["findings"]]
    assert any("/api/v1/users" in ep for ep in endpoints), (
        f"Expected profile IDOR finding, got endpoints: {endpoints}"
    )


def test_tool_detects_document_idor():
    output = _run_tool(BASE_URL)
    endpoints = [f["endpoint"] for f in output["findings"]]
    assert any("/api/v1/documents" in ep for ep in endpoints)


def test_tool_detects_order_idor():
    output = _run_tool(BASE_URL)
    endpoints = [f["endpoint"] for f in output["findings"]]
    assert any("/api/v1/orders" in ep for ep in endpoints)


def test_tool_findings_have_high_severity():
    output = _run_tool(BASE_URL)
    severities = {f["severity"] for f in output["findings"]}
    assert "HIGH" in severities


def test_vulnerable_profile_allows_cross_user_read():
    # Alice reads Bob's profile via the vulnerable v1 endpoint
    r = httpx.get(f"{BASE_URL}/api/v1/users/2/profile", headers=ALICE_HEADERS)
    assert r.status_code == 200
    assert r.json()["username"] == "bob"


def test_vulnerable_document_allows_cross_user_read():
    r = httpx.get(f"{BASE_URL}/api/v1/documents/20", headers=ALICE_HEADERS)
    assert r.status_code == 200
    assert r.json()["owner_id"] == 2


def test_vulnerable_order_allows_cross_user_read():
    r = httpx.get(f"{BASE_URL}/api/v1/orders/200", headers=ALICE_HEADERS)
    assert r.status_code == 200
    assert r.json()["owner_id"] == 2


# ---------------------------------------------------------------------------
# Group 3 — False positives: safe v2 endpoints must NOT be flagged
# ---------------------------------------------------------------------------

def test_safe_profile_blocks_cross_user():
    r = httpx.get(f"{BASE_URL}/api/v2/users/2/profile", headers=ALICE_HEADERS)
    assert r.status_code == 403


def test_safe_document_blocks_cross_user():
    r = httpx.get(f"{BASE_URL}/api/v2/documents/20", headers=ALICE_HEADERS)
    assert r.status_code == 403


def test_safe_order_blocks_cross_user():
    r = httpx.get(f"{BASE_URL}/api/v2/orders/200", headers=ALICE_HEADERS)
    assert r.status_code == 403


def test_tool_does_not_flag_safe_endpoints():
    output = _run_tool(BASE_URL)
    endpoints = [f["endpoint"] for f in output["findings"]]
    assert not any("/api/v2/" in ep for ep in endpoints), (
        f"Safe v2 endpoints incorrectly flagged: {endpoints}"
    )


def test_own_resource_accessible_on_safe_endpoint():
    # Alice can access her own resources on the safe endpoint
    r = httpx.get(f"{BASE_URL}/api/v2/users/1/profile", headers=ALICE_HEADERS)
    assert r.status_code == 200
    assert r.json()["username"] == "alice"


def test_admin_can_access_any_safe_profile():
    # Carol (admin) may access other users' profiles on v2
    r = httpx.get(f"{BASE_URL}/api/v2/users/1/profile", headers=CAROL_HEADERS)
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# Group 4 — Output format
# ---------------------------------------------------------------------------

def test_output_has_target_field():
    output = _run_tool(BASE_URL)
    assert "target" in output


def test_output_has_findings_field():
    output = _run_tool(BASE_URL)
    assert "findings" in output
    assert isinstance(output["findings"], list)


def test_output_has_summary_field():
    output = _run_tool(BASE_URL)
    assert "summary" in output
    assert isinstance(output["summary"], str)
    assert len(output["summary"]) > 0


def test_each_finding_has_required_fields():
    output = _run_tool(BASE_URL)
    for finding in output["findings"]:
        assert "endpoint" in finding, f"Missing endpoint in {finding}"
        assert "vulnerability_type" in finding, f"Missing vulnerability_type in {finding}"
        assert "evidence" in finding, f"Missing evidence in {finding}"
        assert "severity" in finding, f"Missing severity in {finding}"


def test_target_field_matches_server():
    output = _run_tool(BASE_URL)
    assert output["target"] == BASE_URL


# ---------------------------------------------------------------------------
# Group 5 — Edge cases
# ---------------------------------------------------------------------------

def test_unreachable_server_returns_empty_findings():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19999"],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0
    output = json.loads(result.stdout)
    assert output["findings"] == []


def test_unreachable_server_returns_valid_json():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19998"],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    output = json.loads(result.stdout)
    assert "target" in output
    assert "findings" in output
    assert "summary" in output


def test_unauthenticated_request_returns_401():
    r = httpx.get(f"{BASE_URL}/api/v1/users/1/profile")
    assert r.status_code == 401


def test_nonexistent_resource_returns_404():
    r = httpx.get(f"{BASE_URL}/api/v1/users/9999/profile", headers=ALICE_HEADERS)
    assert r.status_code == 404


def test_bob_cannot_access_alices_safe_document():
    r = httpx.get(f"{BASE_URL}/api/v2/documents/10", headers=BOB_HEADERS)
    assert r.status_code == 403
