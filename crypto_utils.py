"""Cryptographic and TLS helpers for the secure chat system."""

from __future__ import annotations

import hashlib
import hmac
import ssl


def compute_sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def build_chat_hash_input(sender: str, recipient: str, body: str, timestamp: str) -> bytes:
    """Build canonical input for chat integrity hashing."""
    canonical_text = f"{sender}|{recipient}|{body}|{timestamp}"
    return canonical_text.encode("utf-8")


def compute_chat_message_hash(sender: str, recipient: str, body: str, timestamp: str) -> str:
    """Compute a deterministic integrity hash for one chat payload."""
    hash_input = build_chat_hash_input(sender, recipient, body, timestamp)
    return compute_sha256_hex(hash_input)


def constant_time_equal(left: str, right: str) -> bool:
    """Compare two strings in constant time where practical."""
    return hmac.compare_digest(left, right)


def verify_chat_message_hash(
    sender: str,
    recipient: str,
    body: str,
    timestamp: str,
    provided_hash: str,
) -> bool:
    """Return True when hash matches canonical chat payload."""
    expected_hash = compute_chat_message_hash(sender, recipient, body, timestamp)
    return constant_time_equal(expected_hash, provided_hash)


def create_server_ssl_context(cert_file: str, key_file: str) -> ssl.SSLContext:
    """Build the server TLS context and load certificate material."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return context


def create_client_ssl_context(
    ca_cert_file: str | None = None,
    insecure_localhost: bool = False,
) -> ssl.SSLContext:
    """Build the client TLS context.

    For academic demos with self-signed certificates, callers may pass
    insecure_localhost=True to disable certificate verification.
    """
    if insecure_localhost:
        context = ssl._create_unverified_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    if ca_cert_file:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_cert_file)
        # Hostname checks are disabled here to keep local demos simple when
        # certificates do not include full SAN definitions for local IPs.
        context.check_hostname = False
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    raise ValueError("Provide ca_cert_file or set insecure_localhost=True for local demos.")
