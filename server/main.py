import threading
import time
import urllib.request
from typing import Optional

import uvicorn
from fastapi import FastAPI, Header, HTTPException

app = FastAPI()

# --- Seed data -----------------------------------------------------------

USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@example.com", "role": "user"},
    2: {"id": 2, "username": "bob",   "email": "bob@example.com",   "role": "user"},
    3: {"id": 3, "username": "carol", "email": "carol@example.com", "role": "admin"},
}

# token -> user_id
TOKENS = {
    "token-alice": 1,
    "token-bob":   2,
    "token-carol": 3,
}

DOCUMENTS = {
    10: {"id": 10, "owner_id": 1, "title": "Alice's budget plan",   "content": "Q1 budget: £50,000"},
    11: {"id": 11, "owner_id": 1, "title": "Alice's project notes", "content": "Project notes: confidential"},
    20: {"id": 20, "owner_id": 2, "title": "Bob's design spec",     "content": "API design v2"},
    21: {"id": 21, "owner_id": 2, "title": "Bob's CV draft",        "content": "Bob's employment history"},
    30: {"id": 30, "owner_id": 3, "title": "Admin policy doc",      "content": "Internal policy: restricted"},
}

ORDERS = {
    100: {"id": 100, "owner_id": 1, "item": "Laptop",  "amount": 1200.00, "status": "shipped"},
    101: {"id": 101, "owner_id": 1, "item": "Monitor", "amount": 350.00,  "status": "pending"},
    200: {"id": 200, "owner_id": 2, "item": "Keyboard","amount": 89.99,   "status": "delivered"},
    300: {"id": 300, "owner_id": 3, "item": "Server",  "amount": 4500.00, "status": "shipped"},
}

# --- Helpers -------------------------------------------------------------

def _resolve_token(authorization: Optional[str]) -> Optional[int]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[7:]
    return TOKENS.get(token)


# --- Health --------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok"}


# =========================================================================
# VULNERABLE endpoints — no ownership check
# =========================================================================

@app.get("/api/v1/users/{user_id}/profile")
def get_profile_vulnerable(user_id: int, authorization: Optional[str] = Header(default=None)):
    """VULNERABLE: returns any user's profile to any authenticated caller."""
    caller_id = _resolve_token(authorization)
    if caller_id is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    user = USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    # BUG: no ownership check — any authenticated user can read any profile
    return user


@app.get("/api/v1/documents/{doc_id}")
def get_document_vulnerable(doc_id: int, authorization: Optional[str] = Header(default=None)):
    """VULNERABLE: returns any document to any authenticated caller."""
    caller_id = _resolve_token(authorization)
    if caller_id is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    doc = DOCUMENTS.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    # BUG: no ownership check
    return doc


@app.get("/api/v1/orders/{order_id}")
def get_order_vulnerable(order_id: int, authorization: Optional[str] = Header(default=None)):
    """VULNERABLE: returns any order to any authenticated caller."""
    caller_id = _resolve_token(authorization)
    if caller_id is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    order = ORDERS.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    # BUG: no ownership check
    return order


# =========================================================================
# SAFE endpoints — ownership enforced
# =========================================================================

@app.get("/api/v2/users/{user_id}/profile")
def get_profile_safe(user_id: int, authorization: Optional[str] = Header(default=None)):
    """SAFE: only the owner (or an admin) may access their own profile."""
    caller_id = _resolve_token(authorization)
    if caller_id is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    user = USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    caller = USERS[caller_id]
    if caller_id != user_id and caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    return user


@app.get("/api/v2/documents/{doc_id}")
def get_document_safe(doc_id: int, authorization: Optional[str] = Header(default=None)):
    """SAFE: only the document owner may access it."""
    caller_id = _resolve_token(authorization)
    if caller_id is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    doc = DOCUMENTS.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    caller = USERS[caller_id]
    if doc["owner_id"] != caller_id and caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    return doc


@app.get("/api/v2/orders/{order_id}")
def get_order_safe(order_id: int, authorization: Optional[str] = Header(default=None)):
    """SAFE: only the order owner may access it."""
    caller_id = _resolve_token(authorization)
    if caller_id is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    order = ORDERS.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    caller = USERS[caller_id]
    if order["owner_id"] != caller_id and caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    return order


# --- Startup helper ------------------------------------------------------

def start(port: int = 3000):
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(30):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health")
            break
        except Exception:
            time.sleep(0.2)
    return server


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=3000)
