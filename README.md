# IDOR Scanner

A Python tool that detects Insecure Direct Object Reference (IDOR) vulnerabilities by authenticating as one user and systematically probing resource endpoints belonging to other users.

## What This Demonstrates

IDOR is a type of broken access control where an application uses user-controllable input (typically an object ID in a URL) to look up a database record and returns it without verifying that the caller owns that record. It consistently ranks in the OWASP Top 10 as one of the most prevalent and easily exploitable vulnerability classes.

The key insight: authentication (proving who you are) is not the same as authorization (proving you're allowed to access *this specific resource*). Many APIs authenticate every request but forget to check ownership on a per-object basis.

```
GET /api/v1/documents/42        Authorization: Bearer token-alice
← HTTP 200  {"owner_id": 2, "content": "Bob's confidential spec"}
```

Alice is authenticated. She should not be able to read Bob's documents. When the server returns them anyway, that is IDOR.

## How It Works

```
repos/idor-scanner/
├── server/main.py     # FastAPI demo server with vulnerable (v1) and safe (v2) endpoints
├── tool/main.py       # CLI scanner that probes for IDOR across three resource types
└── tests/test.py      # 25 pytest tests: health, true positives, false positives, format, edge cases
```

**Demo server** runs on localhost and exposes three resource types — user profiles, documents, and orders — each via two API versions:

| Version | Endpoint | Access control |
|---------|----------|----------------|
| v1 (vulnerable) | `/api/v1/users/{id}/profile` | Checks authentication only |
| v2 (safe) | `/api/v2/users/{id}/profile` | Checks authentication *and* ownership |

The same pattern is repeated for `/documents/{id}` and `/orders/{id}`. Three pre-seeded users (alice, bob, carol/admin) each own distinct resources.

**Scanner tool** authenticates as `alice` and iterates through object IDs belonging to `bob` and `carol`. Any v1 endpoint that returns HTTP 200 for another user's resource is recorded as an IDOR finding. The tool also verifies that the v2 safe endpoints return 403, so it won't generate false positives against properly protected APIs.

**Tests** prove all five requirement groups:
- Server starts and `/health` returns `{"status": "ok"}`
- Tool correctly identifies all three vulnerable v1 endpoints
- Tool does not flag the safe v2 endpoints
- Tool output is valid JSON with all required fields
- Unreachable servers return empty findings without crashing

## Quick Start

```bash
# Install dependencies
pip install -r server/requirements.txt
pip install -r tool/requirements.txt

# Start the demo server
python server/main.py

# In another terminal, run the scanner
python tool/main.py --target http://localhost:3000

# Run the full test suite
pip install -r tests/requirements.txt
cd tests && python -m pytest test.py -v
```

## Example Output

```json
{
  "target": "http://localhost:3000",
  "findings": [
    {
      "endpoint": "/api/v1/users/*/profile",
      "vulnerability_type": "IDOR",
      "evidence": "Authenticated as user 1 (alice), successfully accessed user profile(s) belonging to other users: http://localhost:3000/api/v1/users/2/profile, http://localhost:3000/api/v1/users/3/profile",
      "severity": "HIGH",
      "accessible_ids": [
        "http://localhost:3000/api/v1/users/2/profile",
        "http://localhost:3000/api/v1/users/3/profile"
      ]
    },
    {
      "endpoint": "/api/v1/documents/*",
      "vulnerability_type": "IDOR",
      "evidence": "Authenticated as user 1 (alice), successfully accessed document(s) belonging to other users: http://localhost:3000/api/v1/documents/20, http://localhost:3000/api/v1/documents/21, http://localhost:3000/api/v1/documents/30",
      "severity": "HIGH",
      "accessible_ids": [
        "http://localhost:3000/api/v1/documents/20",
        "http://localhost:3000/api/v1/documents/21",
        "http://localhost:3000/api/v1/documents/30"
      ]
    },
    {
      "endpoint": "/api/v1/orders/*",
      "vulnerability_type": "IDOR",
      "evidence": "Authenticated as user 1 (alice), successfully accessed order(s) belonging to other users: http://localhost:3000/api/v1/orders/200, http://localhost:3000/api/v1/orders/300",
      "severity": "HIGH",
      "accessible_ids": [
        "http://localhost:3000/api/v1/orders/200",
        "http://localhost:3000/api/v1/orders/300"
      ]
    }
  ],
  "summary": "Found 3 IDOR vulnerability/vulnerabilities at http://localhost:3000. Vulnerable v1 endpoints expose resources across user boundaries; v2 endpoints correctly enforce ownership."
}
```

## Key Takeaways

- **Authentication ≠ authorization.** A valid token only proves identity; it says nothing about which objects that identity is allowed to touch. Both checks must happen per request.
- **Server-side ownership enforcement is mandatory.** Never rely on the client to send only their own IDs. Treat every incoming ID as potentially attacker-controlled.
- **Sequential numeric IDs make IDOR trivially exploitable.** Using UUIDs or opaque tokens for resource IDs makes automated scanning harder, but is not a substitute for proper access control.
- **Admin roles need explicit bypass logic.** The v2 endpoints in this demo allow admins to access any resource — this is intentional and must be tested separately to avoid blocking legitimate administrative functions.
- **IDOR in write operations is worse.** This demo covers reads, but the same flaw in `PUT /documents/{id}` or `DELETE /orders/{id}` allows data modification and deletion across user boundaries.

## Further Reading

- [OWASP — Broken Access Control (A01:2021)](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Testing Guide — Testing for IDOR](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [PortSwigger Web Security Academy — IDOR](https://portswigger.net/web-security/access-control/idor)
