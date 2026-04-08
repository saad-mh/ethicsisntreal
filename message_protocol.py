"""Protocol helpers for newline-delimited JSON chat messages.

This module centralizes message construction and parsing so server and client
share one contract.
"""

from __future__ import annotations

import json
from typing import Any

PROTOCOL_VERSION = "1.0"
MESSAGE_TERMINATOR = "\n"

MESSAGE_TYPE_HANDSHAKE = "HANDSHAKE"
MESSAGE_TYPE_AUTH = "AUTH"
MESSAGE_TYPE_AUTH_RESPONSE = "AUTH_RESPONSE"
MESSAGE_TYPE_CHAT = "CHAT"
MESSAGE_TYPE_ERROR = "ERROR"
MESSAGE_TYPE_EXIT = "EXIT"
MESSAGE_TYPE_USER_LIST = "USER_LIST"
MESSAGE_TYPE_USER_LIST_REQUEST = "USER_LIST_REQUEST"


class ProtocolError(ValueError):
    """Raised when a message violates the protocol contract."""


def _serialize_json(payload: dict[str, Any]) -> str:
    """Serialize payload with compact formatting for socket transfer."""
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def to_wire_message(payload: dict[str, Any]) -> str:
    """Create the transport string for one message."""
    return f"{_serialize_json(payload)}{MESSAGE_TERMINATOR}"


def extract_complete_messages(buffer: str) -> tuple[list[str], str]:
    """Split a text buffer into complete raw messages and remainder."""
    if MESSAGE_TERMINATOR not in buffer:
        return [], buffer

    parts = buffer.split(MESSAGE_TERMINATOR)
    return parts[:-1], parts[-1]


def parse_message(raw_message: str) -> dict[str, Any]:
    """Parse and validate that a raw message is a JSON object with type."""
    try:
        payload = json.loads(raw_message)
    except json.JSONDecodeError as exc:
        raise ProtocolError("Malformed JSON message.") from exc

    if not isinstance(payload, dict):
        raise ProtocolError("Message payload must be a JSON object.")

    message_type = payload.get("type")
    if not isinstance(message_type, str) or not message_type.strip():
        raise ProtocolError("Message field 'type' is required.")

    return payload


def validate_required_fields(payload: dict[str, Any], required_fields: list[str]) -> None:
    """Raise a protocol error if any required fields are missing."""
    missing_fields = [field for field in required_fields if field not in payload]
    if missing_fields:
        joined = ", ".join(missing_fields)
        raise ProtocolError(f"Message is missing required fields: {joined}")


def ensure_message_type(payload: dict[str, Any], expected_type: str) -> None:
    """Ensure a payload contains the expected type."""
    actual_type = payload.get("type")
    if actual_type != expected_type:
        raise ProtocolError(f"Expected message type '{expected_type}', got '{actual_type}'.")


def build_handshake_message(server_name: str) -> dict[str, Any]:
    return {
        "type": MESSAGE_TYPE_HANDSHAKE,
        "version": PROTOCOL_VERSION,
        "server_name": server_name,
    }


def build_auth_message(username: str, password: str) -> dict[str, Any]:
    return {
        "type": MESSAGE_TYPE_AUTH,
        "username": username,
        "password": password,
    }


def build_auth_response(success: bool, message: str) -> dict[str, Any]:
    return {
        "type": MESSAGE_TYPE_AUTH_RESPONSE,
        "success": success,
        "message": message,
    }


def build_chat_message(
    sender: str,
    recipient: str,
    body: str,
    timestamp: str,
    message_hash: str,
) -> dict[str, Any]:
    return {
        "type": MESSAGE_TYPE_CHAT,
        "sender": sender,
        "recipient": recipient,
        "body": body,
        "timestamp": timestamp,
        "hash": message_hash,
    }


def build_error_message(code: int, message: str, details: str = "") -> dict[str, Any]:
    payload: dict[str, Any] = {
        "type": MESSAGE_TYPE_ERROR,
        "code": code,
        "message": message,
    }
    if details:
        payload["details"] = details
    return payload


def build_exit_message(username: str, reason: str = "user_disconnect") -> dict[str, Any]:
    return {
        "type": MESSAGE_TYPE_EXIT,
        "username": username,
        "reason": reason,
    }


def build_user_list_message(users: list[str]) -> dict[str, Any]:
    return {
        "type": MESSAGE_TYPE_USER_LIST,
        "users": users,
        "count": len(users),
    }


def build_user_list_request_message() -> dict[str, Any]:
    return {"type": MESSAGE_TYPE_USER_LIST_REQUEST}


def extract_auth_fields(payload: dict[str, Any]) -> tuple[str, str]:
    ensure_message_type(payload, MESSAGE_TYPE_AUTH)
    validate_required_fields(payload, ["username", "password"])

    username = payload["username"]
    password = payload["password"]
    if not isinstance(username, str) or not isinstance(password, str):
        raise ProtocolError("Authentication fields must be strings.")
    return username, password


def extract_chat_fields(payload: dict[str, Any]) -> tuple[str, str, str, str, str]:
    ensure_message_type(payload, MESSAGE_TYPE_CHAT)
    validate_required_fields(payload, ["sender", "recipient", "body", "timestamp", "hash"])

    sender = payload["sender"]
    recipient = payload["recipient"]
    body = payload["body"]
    timestamp = payload["timestamp"]
    message_hash = payload["hash"]

    if not all(isinstance(value, str) for value in (sender, recipient, body, timestamp, message_hash)):
        raise ProtocolError("Chat fields must be strings.")

    return sender, recipient, body, timestamp, message_hash


def extract_exit_fields(payload: dict[str, Any]) -> tuple[str, str]:
    ensure_message_type(payload, MESSAGE_TYPE_EXIT)
    validate_required_fields(payload, ["username", "reason"])

    username = payload["username"]
    reason = payload["reason"]
    if not isinstance(username, str) or not isinstance(reason, str):
        raise ProtocolError("Exit fields must be strings.")

    return username, reason
