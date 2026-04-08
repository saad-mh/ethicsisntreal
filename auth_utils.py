"""Authentication helpers for user credential loading and validation."""

from __future__ import annotations

import hmac
import json


class AuthenticationError(ValueError):
    """Raised when authentication data is malformed."""


def normalize_username(username: str) -> str:
    """Normalize username values for consistent lookups."""
    return username.strip().lower()


def load_users_file(users_file_path: str) -> dict[str, str]:
    """Load local username/password mappings from JSON."""
    with open(users_file_path, "r", encoding="utf-8") as users_file:
        raw_data = json.load(users_file)

    if not isinstance(raw_data, dict):
        raise AuthenticationError("users.json must contain a JSON object.")

    users: dict[str, str] = {}
    for username, password in raw_data.items():
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthenticationError("All usernames and passwords in users.json must be strings.")
        users[normalize_username(username)] = password

    return users


def validate_auth_payload(username: str, password: str) -> tuple[bool, str]:
    """Validate basic auth payload rules before lookup."""
    if not username or not username.strip():
        return False, "Username cannot be empty."
    if not password:
        return False, "Password cannot be empty."
    return True, ""


def user_exists(users: dict[str, str], username: str) -> bool:
    """Return True if a normalized username exists in the credential map."""
    return normalize_username(username) in users


def verify_password_plaintext(users: dict[str, str], username: str, password: str) -> bool:
    """Perform constant-time plaintext password comparison for assignment scope."""
    normalized_username = normalize_username(username)
    expected_password = users.get(normalized_username)
    if expected_password is None:
        return False
    return hmac.compare_digest(expected_password, password)
