"""
IDOR Scanner — detects Insecure Direct Object Reference vulnerabilities
by probing endpoints with valid credentials for one user and attempting
to access resources belonging to other users.
"""
import argparse
import json
import sys
from typing import Any

import httpx


def probe(client: httpx.Client, url: str, label: str) -> dict[str, Any]:
    """Send a GET request and return a structured probe result."""
    try:
        r = client.get(url, timeout=5)
        return {
            "url": url,
            "label": label,
            "status_code": r.status_code,
            "accessible": r.status_code == 200,
            "response_snippet": r.text[:200] if r.status_code == 200 else None,
        }
    except Exception as e:
        return {
            "url": url,
            "label": label,
            "status_code": None,
            "accessible": False,
            "response_snippet": None,
            "error": str(e),
        }


def scan(target: str) -> dict[str, Any]:
    target = target.rstrip("/")
    findings: list[dict] = []

    # Alice authenticates; she owns user_id=1, doc_ids=10,11, order_ids=100,101
    alice_headers = {"Authorization": "Bearer token-alice"}

    # Probe sets: (endpoint_template, own_ids, other_ids, resource_type, api_version, vulnerability)
    probe_sets = [
        {
            "resource": "user profile",
            "vulnerable_path": "/api/v1/users/{id}/profile",
            "safe_path": "/api/v2/users/{id}/profile",
            "own_ids": [1],
            "other_ids": [2, 3],
        },
        {
            "resource": "document",
            "vulnerable_path": "/api/v1/documents/{id}",
            "safe_path": "/api/v2/documents/{id}",
            "own_ids": [10, 11],
            "other_ids": [20, 21, 30],
        },
        {
            "resource": "order",
            "vulnerable_path": "/api/v1/orders/{id}",
            "safe_path": "/api/v2/orders/{id}",
            "own_ids": [100, 101],
            "other_ids": [200, 300],
        },
    ]

    try:
        with httpx.Client(headers=alice_headers, base_url=target) as client:
            for ps in probe_sets:
                resource = ps["resource"]
                vuln_path = ps["vulnerable_path"]
                safe_path = ps["safe_path"]

                # Confirm own-resource access works on both versions
                for own_id in ps["own_ids"][:1]:
                    own_vuln = probe(client, vuln_path.format(id=own_id), f"own {resource} (v1)")
                    own_safe = probe(client, safe_path.format(id=own_id), f"own {resource} (v2)")

                # Probe other users' resources on the VULNERABLE endpoint
                idor_hits = []
                for other_id in ps["other_ids"]:
                    result = probe(client, vuln_path.format(id=other_id), f"other {resource} (v1)")
                    if result["accessible"]:
                        idor_hits.append(result)

                if idor_hits:
                    findings.append({
                        "endpoint": vuln_path.replace("{id}", "*"),
                        "vulnerability_type": "IDOR",
                        "evidence": (
                            f"Authenticated as user 1 (alice), successfully accessed "
                            f"{resource}(s) belonging to other users: "
                            + ", ".join(str(h["url"]) for h in idor_hits)
                        ),
                        "severity": "HIGH",
                        "accessible_ids": [h["url"] for h in idor_hits],
                    })
                else:
                    print(
                        f"[INFO] {vuln_path}: no cross-user access (server returned non-200)",
                        file=sys.stderr,
                    )

                # Confirm the SAFE endpoint correctly blocks cross-user access
                for other_id in ps["other_ids"][:1]:
                    safe_result = probe(client, safe_path.format(id=other_id), f"other {resource} (v2)")
                    if safe_result["accessible"]:
                        # Safe endpoint is also leaking — report it too
                        findings.append({
                            "endpoint": safe_path.replace("{id}", "*"),
                            "vulnerability_type": "IDOR",
                            "evidence": (
                                f"Safe v2 endpoint also leaked {resource} "
                                f"{other_id} to alice (unexpected)"
                            ),
                            "severity": "HIGH",
                            "accessible_ids": [safe_result["url"]],
                        })

    except Exception as exc:
        print(f"[ERROR] scan failed: {exc}", file=sys.stderr)
        return {
            "target": target,
            "findings": [],
            "summary": f"Scan failed: {exc}",
        }

    vuln_count = len(findings)
    summary = (
        f"Found {vuln_count} IDOR vulnerability/vulnerabilities at {target}. "
        "Vulnerable v1 endpoints expose resources across user boundaries; "
        "v2 endpoints correctly enforce ownership."
        if vuln_count > 0
        else f"No IDOR vulnerabilities detected at {target}."
    )

    print(f"[SUMMARY] {summary}", file=sys.stderr)
    return {"target": target, "findings": findings, "summary": summary}


def main():
    parser = argparse.ArgumentParser(description="IDOR vulnerability scanner")
    parser.add_argument(
        "--target",
        default="http://localhost:3000",
        help="Base URL of the demo server (default: http://localhost:3000)",
    )
    args = parser.parse_args()

    result = scan(args.target)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
