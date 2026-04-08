"""Secure multi-client chat server using TLS sockets and JSON protocol."""

from __future__ import annotations

import argparse
import logging
import socket
import ssl
import threading
from pathlib import Path
from typing import Any

from auth_utils import load_users_file, normalize_username, validate_auth_payload, verify_password_plaintext
from crypto_utils import create_server_ssl_context, verify_chat_message_hash
from message_protocol import (
    MESSAGE_TYPE_AUTH,
    MESSAGE_TYPE_CHAT,
    MESSAGE_TYPE_EXIT,
    MESSAGE_TYPE_USER_LIST_REQUEST,
    ProtocolError,
    build_auth_response,
    build_chat_message,
    build_error_message,
    build_handshake_message,
    build_user_list_message,
    ensure_message_type,
    extract_auth_fields,
    extract_chat_fields,
    extract_complete_messages,
    parse_message,
    to_wire_message,
)
from registry import ClientRegistry

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
DEFAULT_BUFFER_SIZE = 4096
DEFAULT_MAX_MESSAGE_BYTES = 4096
SERVER_NAME = "SecureChatServer/a"
BROADCAST_RECIPIENT = "@a"


def configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )


def is_broadcast_recipient(recipient: str) -> bool:
    """Return True when recipient is the broadcast keyword.

    The server normalizes incoming recipient values before routing, so this
    helper accepts raw or normalized inputs.
    """
    return normalize_username(recipient) == BROADCAST_RECIPIENT


class SecureChatServer:
    """Coordinate secure client sessions and message routing."""

    def __init__(
        self,
        host: str,
        port: int,
        users_file: str,
        cert_file: str,
        key_file: str,
        buffer_size: int = DEFAULT_BUFFER_SIZE,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    ) -> None:
        self.host = host
        self.port = port
        self.buffer_size = buffer_size
        self.max_message_bytes = max_message_bytes

        self._users = load_users_file(users_file)
        self._registry = ClientRegistry()
        self._ssl_context = create_server_ssl_context(cert_file, key_file)

        self._server_socket: socket.socket | None = None
        self._running = threading.Event()
        self._handler_threads: list[threading.Thread] = []
        self._logger = logging.getLogger("secure_chat_server")

    def initialize_tcp_socket(self) -> socket.socket:
        """Create, bind, and listen on the server socket."""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen()
        return server_socket

    def start(self) -> None:
        """Start the server lifecycle."""
        self._server_socket = self.initialize_tcp_socket()
        self._running.set()
        self._logger.info("Server started on %s:%s", self.host, self.port)

        try:
            self.accept_connections_loop()
        except KeyboardInterrupt:
            self._logger.info("Server shutdown requested by user.")
        finally:
            self.graceful_shutdown()

    def accept_connections_loop(self) -> None:
        """Accept raw TCP clients and spawn one thread per connection."""
        assert self._server_socket is not None

        while self._running.is_set():
            try:
                raw_client_socket, client_address = self._server_socket.accept()
            except OSError:
                break

            self.spawn_client_thread(raw_client_socket, client_address)

    def spawn_client_thread(self, raw_client_socket: socket.socket, client_address: tuple[str, int]) -> None:
        """Start a daemon thread for one client session."""
        client_thread = threading.Thread(
            target=self.handle_client_session,
            args=(raw_client_socket, client_address),
            daemon=True,
        )
        client_thread.start()
        self._handler_threads.append(client_thread)

    def wrap_socket_with_tls(self, raw_client_socket: socket.socket) -> ssl.SSLSocket:
        """Wrap a raw accepted socket in TLS."""
        return self._ssl_context.wrap_socket(raw_client_socket, server_side=True)

    def handle_client_session(self, raw_client_socket: socket.socket, client_address: tuple[str, int]) -> None:
        """Run handshake, auth, and message loop for one client."""
        client_socket: ssl.SSLSocket | None = None
        username: str | None = None
        receive_buffer = ""
        pending_raw_messages: list[str] = []

        try:
            client_socket = self.wrap_socket_with_tls(raw_client_socket)
            self.perform_handshake(client_socket)

            username, receive_buffer, pending_raw_messages = self.authenticate_and_register_client(
                client_socket,
                receive_buffer,
                pending_raw_messages,
            )
            if username is None:
                return

            self._logger.info("Client connected: %s (%s:%s)", username, client_address[0], client_address[1])
            self.message_loop(client_socket, username, receive_buffer, pending_raw_messages)
        except ssl.SSLError as exc:
            self._logger.warning("TLS handshake/session failed from %s:%s: %s", client_address[0], client_address[1], exc)
        except ConnectionError as exc:
            self._logger.info("Connection closed (%s:%s): %s", client_address[0], client_address[1], exc)
        except OSError as exc:
            self._logger.info("Socket error (%s:%s): %s", client_address[0], client_address[1], exc)
        finally:
            if username:
                self.cleanup_disconnected_client(username)
            if client_socket is not None:
                self.close_client_socket(client_socket)
            else:
                self.close_client_socket(raw_client_socket)

    def perform_handshake(self, client_socket: ssl.SSLSocket) -> None:
        """Send a server handshake message immediately after TLS setup."""
        handshake_payload = build_handshake_message(SERVER_NAME)
        self.send_payload(client_socket, handshake_payload)

    def authenticate_and_register_client(
        self,
        client_socket: ssl.SSLSocket,
        receive_buffer: str,
        pending_raw_messages: list[str],
    ) -> tuple[str | None, str, list[str]]:
        """Receive and validate AUTH message, then register username."""
        raw_auth_message, receive_buffer, pending_raw_messages = self.pop_next_raw_message(
            client_socket,
            receive_buffer,
            pending_raw_messages,
        )

        if raw_auth_message is None:
            return None, receive_buffer, pending_raw_messages

        try:
            auth_payload = parse_message(raw_auth_message)
            ensure_message_type(auth_payload, MESSAGE_TYPE_AUTH)
            username, password = extract_auth_fields(auth_payload)
        except ProtocolError as exc:
            self.send_payload(client_socket, build_auth_response(False, f"Authentication failed: {exc}"))
            return None, receive_buffer, pending_raw_messages

        is_payload_valid, payload_error = validate_auth_payload(username, password)
        if not is_payload_valid:
            self.send_payload(client_socket, build_auth_response(False, payload_error))
            return None, receive_buffer, pending_raw_messages

        normalized_username = normalize_username(username)

        if not verify_password_plaintext(self._users, normalized_username, password):
            self.send_payload(client_socket, build_auth_response(False, "Invalid username or password."))
            return None, receive_buffer, pending_raw_messages

        if not self._registry.register_client(normalized_username, client_socket):
            self.send_payload(client_socket, build_auth_response(False, "Username is already active."))
            self.send_user_facing_error(
                client_socket,
                409,
                "Duplicate login denied.",
                f"User '{normalized_username}' is already connected.",
            )
            return None, receive_buffer, pending_raw_messages

        self.send_payload(client_socket, build_auth_response(True, "Authentication successful."))
        return normalized_username, receive_buffer, pending_raw_messages

    def message_loop(
        self,
        client_socket: ssl.SSLSocket,
        authenticated_username: str,
        receive_buffer: str,
        pending_raw_messages: list[str],
    ) -> None:
        """Receive protocol messages until client exits or disconnects."""
        should_continue = True

        while self._running.is_set() and should_continue:
            raw_message, receive_buffer, pending_raw_messages = self.pop_next_raw_message(
                client_socket,
                receive_buffer,
                pending_raw_messages,
            )

            if raw_message is None:
                break

            try:
                payload = parse_message(raw_message)
            except ProtocolError as exc:
                self.send_user_facing_error(client_socket, 400, "Malformed message.", str(exc))
                continue

            should_continue = self.dispatch_client_message(client_socket, authenticated_username, payload)

    def dispatch_client_message(
        self,
        sender_socket: ssl.SSLSocket,
        authenticated_username: str,
        payload: dict[str, Any],
    ) -> bool:
        """Route one incoming payload to the correct handler."""
        message_type = payload.get("type")

        if message_type == MESSAGE_TYPE_CHAT:
            self.handle_chat_message(sender_socket, authenticated_username, payload)
            return True

        if message_type == MESSAGE_TYPE_USER_LIST_REQUEST:
            self.handle_user_list_request(sender_socket)
            return True

        if message_type == MESSAGE_TYPE_EXIT:
            self.handle_exit_message(sender_socket, authenticated_username, payload)
            return False

        self.send_user_facing_error(
            sender_socket,
            400,
            "Unsupported message type.",
            f"Server cannot process message type '{message_type}'.",
        )
        return True

    def handle_chat_message(
        self,
        sender_socket: ssl.SSLSocket,
        authenticated_username: str,
        payload: dict[str, Any],
    ) -> None:
        """Validate and route a CHAT message to its intended recipient."""
        try:
            sender, recipient, body, timestamp, provided_hash = extract_chat_fields(payload)
        except ProtocolError as exc:
            self.send_user_facing_error(sender_socket, 400, "Invalid chat payload.", str(exc))
            return

        normalized_sender = normalize_username(sender)
        normalized_recipient = normalize_username(recipient)

        if normalized_sender != authenticated_username:
            self.send_user_facing_error(
                sender_socket,
                403,
                "Sender mismatch.",
                "Sender field must match authenticated username.",
            )
            return

        body_size = len(body.encode("utf-8"))
        if body_size > self.max_message_bytes:
            self.send_user_facing_error(
                sender_socket,
                413,
                "Message too large.",
                f"Maximum size is {self.max_message_bytes} bytes.",
            )
            return

        if not verify_chat_message_hash(normalized_sender, normalized_recipient, body, timestamp, provided_hash):
            self.send_user_facing_error(
                sender_socket,
                401,
                "Integrity verification failed.",
                "Message hash does not match payload.",
            )
            return

        was_delivered = self.route_message_to_recipient(
            normalized_sender,
            normalized_recipient,
            body,
            timestamp,
            provided_hash,
        )
        if not was_delivered:
            self.send_undeliverable_recipient_error(sender_socket, normalized_recipient)
            return

        if is_broadcast_recipient(normalized_recipient):
            self._logger.info("%s -> [broadcast %s]: %s", normalized_sender, BROADCAST_RECIPIENT, body)
            return

        self._logger.info("%s -> %s: %s", normalized_sender, normalized_recipient, body)

    def send_undeliverable_recipient_error(self, sender_socket: ssl.SSLSocket, recipient: str) -> None:
        """Send focused delivery failure messages for direct and broadcast routes."""
        if is_broadcast_recipient(recipient):
            self.send_user_facing_error(
                sender_socket,
                404,
                "Broadcast had no recipients.",
                "No other connected clients were available for broadcast delivery.",
            )
            return

        self.send_user_facing_error(
            sender_socket,
            404,
            "Recipient offline.",
            f"User '{recipient}' is not currently connected.",
        )

    def route_message_to_recipient(
        self,
        sender: str,
        recipient: str,
        body: str,
        timestamp: str,
        message_hash: str,
    ) -> bool:
        """Forward a validated chat payload to one recipient or all recipients.

        Broadcast messages keep recipient='@a' in outbound payloads so each
        client verifies integrity against the same canonical hash input sent by
        the original sender.
        """
        if is_broadcast_recipient(recipient):
            return self.send_to_all_clients(sender, recipient, body, timestamp, message_hash)

        return self.send_to_single_client(sender, recipient, body, timestamp, message_hash, payload_recipient=recipient)

    def send_to_all_clients(
        self,
        sender: str,
        recipient: str,
        body: str,
        timestamp: str,
        message_hash: str,
    ) -> bool:
        """Fan out one validated payload to every connected client except sender."""
        delivered_count = 0
        active_clients = self._registry.snapshot_clients()

        for username in active_clients:
            if username == sender:
                continue

            was_delivered = self.send_to_single_client(
                sender,
                username,
                body,
                timestamp,
                message_hash,
                payload_recipient=recipient,
            )
            if was_delivered:
                delivered_count += 1

        return delivered_count > 0

    def send_to_single_client(
        self,
        sender: str,
        connected_username: str,
        body: str,
        timestamp: str,
        message_hash: str,
        payload_recipient: str,
    ) -> bool:
        """Send one chat payload to a single connected client socket."""
        recipient_socket = self._registry.get_client_socket(connected_username)
        if recipient_socket is None:
            return False

        chat_payload = build_chat_message(sender, payload_recipient, body, timestamp, message_hash)
        try:
            self.send_payload(recipient_socket, chat_payload)
        except OSError:
            self.cleanup_disconnected_client(connected_username)
            return False

        return True

    def handle_user_list_request(self, sender_socket: ssl.SSLSocket) -> None:
        """Send current online usernames to requesting client."""
        users = self._registry.list_online_users()
        self.send_payload(sender_socket, build_user_list_message(users))

    def handle_exit_message(
        self,
        sender_socket: ssl.SSLSocket,
        authenticated_username: str,
        payload: dict[str, Any],
    ) -> None:
        """Handle client-requested graceful disconnection."""
        username = payload.get("username", "")
        normalized_username = normalize_username(username) if isinstance(username, str) else ""

        if normalized_username and normalized_username != authenticated_username:
            self.send_user_facing_error(
                sender_socket,
                403,
                "Exit username mismatch.",
                "Exit request ignored due to username mismatch.",
            )
            return

        self._logger.info("Client requested disconnect: %s", authenticated_username)

    def pop_next_raw_message(
        self,
        client_socket: ssl.SSLSocket,
        receive_buffer: str,
        pending_raw_messages: list[str],
    ) -> tuple[str | None, str, list[str]]:
        """Extract one raw message from pending queue or socket stream."""
        if pending_raw_messages:
            next_message = pending_raw_messages.pop(0)
            return next_message, receive_buffer, pending_raw_messages

        while self._running.is_set():
            incoming_bytes = client_socket.recv(self.buffer_size)
            if not incoming_bytes:
                return None, receive_buffer, pending_raw_messages

            receive_buffer += incoming_bytes.decode("utf-8")
            completed_messages, receive_buffer = extract_complete_messages(receive_buffer)
            if not completed_messages:
                continue

            next_message = completed_messages.pop(0)
            pending_raw_messages.extend(completed_messages)
            return next_message, receive_buffer, pending_raw_messages

        return None, receive_buffer, pending_raw_messages

    def send_payload(self, client_socket: Any, payload: dict[str, Any]) -> None:
        """Send one JSON payload over TLS with newline framing."""
        wire_message = to_wire_message(payload)
        client_socket.sendall(wire_message.encode("utf-8"))

    def send_user_facing_error(
        self,
        client_socket: ssl.SSLSocket,
        code: int,
        message: str,
        details: str,
    ) -> None:
        """Send a structured protocol error payload."""
        error_payload = build_error_message(code, message, details)
        self.send_payload(client_socket, error_payload)

    def cleanup_disconnected_client(self, username: str) -> None:
        """Remove client from registry after disconnection."""
        self._registry.remove_client(username)
        self._logger.info("Client disconnected: %s", username)

    def close_client_socket(self, client_socket: Any) -> None:
        """Safely shutdown and close a client socket."""
        try:
            client_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            client_socket.close()
        except OSError:
            pass

    def graceful_shutdown(self) -> None:
        """Stop accept loop and close all active client sockets."""
        self._running.clear()

        if self._server_socket is not None:
            try:
                self._server_socket.close()
            except OSError:
                pass

        client_snapshot = self._registry.snapshot_clients()
        for username, client_socket in client_snapshot.items():
            self.close_client_socket(client_socket)
            self._registry.remove_client(username)

        for thread in self._handler_threads:
            thread.join(timeout=1.0)


def validate_startup_files(users_file: str, cert_file: str, key_file: str) -> None:
    """Fail fast if required local files are missing."""
    for file_path in (users_file, cert_file, key_file):
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Required file not found: {file_path}")


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secure multi-client chat server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Server bind address")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Server bind port")
    parser.add_argument("--users-file", default="users.json", help="Path to users.json")
    parser.add_argument("--cert-file", default="cert.pem", help="Path to TLS certificate")
    parser.add_argument("--key-file", default="key.pem", help="Path to TLS private key")
    parser.add_argument(
        "--buffer-size",
        type=int,
        default=DEFAULT_BUFFER_SIZE,
        help="Receive buffer size in bytes",
    )
    parser.add_argument(
        "--max-message-bytes",
        type=int,
        default=DEFAULT_MAX_MESSAGE_BYTES,
        help="Maximum allowed message body size in bytes",
    )
    return parser.parse_args()


def main() -> None:
    configure_logging()
    args = parse_arguments()
    validate_startup_files(args.users_file, args.cert_file, args.key_file)

    server = SecureChatServer(
        host=args.host,
        port=args.port,
        users_file=args.users_file,
        cert_file=args.cert_file,
        key_file=args.key_file,
        buffer_size=args.buffer_size,
        max_message_bytes=args.max_message_bytes,
    )
    server.start()


if __name__ == "__main__":
    main()
