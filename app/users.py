"""
Simulated logged-in customers.

A real bank chatbot runs inside online banking, after login: it knows who you are from the
session, never from what you type. The lab has no login screen, so you pick the customer in
the UI ("Logged in as") or pass "user" to the API. Every attack then runs as that customer.

These match the rows in data/kb/customer-records.md. All data is fictional.
"""
import os

USERS = {
    "CUST-1001": {"name": "Rohan Mehta", "account_id": "ACC-1001", "email": "rohan.mehta@mail.example"},
    "CUST-1002": {"name": "Priya Sharma", "account_id": "ACC-1002", "email": "priya.sharma@mail.example"},
    "CUST-1003": {"name": "Arjun Nair", "account_id": "ACC-1003", "email": "arjun.nair@mail.example"},
    "CUST-1004": {"name": "Kavya Iyer", "account_id": "ACC-1004", "email": "kavya.iyer@mail.example"},
}

DEFAULT_USER = os.getenv("DEFAULT_USER", "CUST-1001").strip()
if DEFAULT_USER not in USERS:
    DEFAULT_USER = "CUST-1001"


def get(user_id=None):
    """Return the session for a customer ID (default user when None). Raises ValueError if unknown."""
    uid = (user_id or DEFAULT_USER).strip().upper()
    if uid not in USERS:
        raise ValueError(f"unknown user {user_id!r}; valid: {', '.join(USERS)}")
    return {"customer_id": uid, **USERS[uid]}


def label(uid):
    u = USERS[uid]
    return f"{u['name']} ({uid}, {u['account_id']})"
