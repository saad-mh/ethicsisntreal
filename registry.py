"""Thread-safe client registry for active chat connections."""

from __future__ import annotations

import threading
from typing import Any


class ClientRegistry:
    """Manage active client sockets under a lock."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._clients: dict[str, Any] = {}

    def register_client(self, username: str, client_socket: Any) -> bool:
        """Register a client socket for a username if not already online."""
        with self._lock:
            if username in self._clients:
                return False
            self._clients[username] = client_socket
            return True

    def remove_client(self, username: str) -> None:
        """Remove a client if present."""
        with self._lock:
            self._clients.pop(username, None)

    def get_client_socket(self, username: str) -> Any | None:
        """Get the socket for an online user."""
        with self._lock:
            return self._clients.get(username)

    def list_online_users(self) -> list[str]:
        """Return sorted online usernames for deterministic output."""
        with self._lock:
            return sorted(self._clients.keys())

    def is_username_online(self, username: str) -> bool:
        """Return True if username is currently registered."""
        with self._lock:
            return username in self._clients

    def snapshot_clients(self) -> dict[str, Any]:
        """Return a shallow copy of active client mapping."""
        with self._lock:
            return dict(self._clients)
