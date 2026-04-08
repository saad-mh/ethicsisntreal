"""Secure chat client using TLS sockets and newline-delimited JSON protocol."""

from __future__ import annotations

import argparse
import getpass
import socket
import ssl
import threading
from datetime import datetime, timezone
from typing import Any, Callable, List

from auth_utils import normalize_username
from crypto_utils import compute_chat_message_hash, create_client_ssl_context, verify_chat_message_hash
from message_protocol import (
    MESSAGE_TYPE_AUTH_RESPONSE,
    MESSAGE_TYPE_CHAT,
    MESSAGE_TYPE_ERROR,
    MESSAGE_TYPE_HANDSHAKE,
    MESSAGE_TYPE_USER_LIST,
    ProtocolError,
    build_auth_message,
    build_exit_message,
    build_user_list_request_message,
    build_chat_message,
    ensure_message_type,
    extract_chat_fields,
    extract_complete_messages,
    parse_message,
    to_wire_message,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
DEFAULT_BUFFER_SIZE = 4096
BROADCAST_RECIPIENT = "@a"


def is_broadcast_recipient(recipient: str) -> bool:
    """Return True when recipient matches the reserved broadcast keyword."""
    return normalize_username(recipient) == BROADCAST_RECIPIENT

StatusCallback = Callable[[str], None]
ChatCallback = Callable[[str, str, str], None]
UserListCallback = Callable[[List[str]], None]
ErrorCallback = Callable[[str, str, str], None]
DisconnectCallback = Callable[[str], None]


class SecureChatClient:
    """Manage one secure chat client session and CLI experience."""

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        buffer_size: int,
        ca_cert_file: str | None,
        insecure_localhost: bool,
        on_status: StatusCallback | None = None,
        on_chat: ChatCallback | None = None,
        on_user_list: UserListCallback | None = None,
        on_error: ErrorCallback | None = None,
        on_disconnect: DisconnectCallback | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.username = normalize_username(username)
        self.password = password
        self.buffer_size = buffer_size
        self._on_status = on_status
        self._on_chat = on_chat
        self._on_user_list = on_user_list
        self._on_error = on_error
        self._on_disconnect = on_disconnect

        self._ssl_context = create_client_ssl_context(
            ca_cert_file=ca_cert_file,
            insecure_localhost=insecure_localhost,
        )

        self._socket: ssl.SSLSocket | None = None
        self._running = threading.Event()
        self._send_lock = threading.Lock()
        self._receiver_thread: threading.Thread | None = None

        self._receive_buffer = ""
        self._pending_raw_messages: list[str] = []
        self._last_recipient: str | None = None
        self._exit_sent = False
        self._authenticated = False

    @property
    def is_connected(self) -> bool:
        return self._socket is not None and self._running.is_set()

    @property
    def is_authenticated(self) -> bool:
        return self._authenticated

    def _emit_status(self, message: str) -> None:
        if self._on_status is not None:
            self._on_status(message)
            return
        print(message)

    def _emit_chat(self, sender: str, body: str, timestamp: str) -> None:
        if self._on_chat is not None:
            self._on_chat(sender, body, timestamp)
            return
        print(f"[{timestamp}] {sender}: {body}")

    def _emit_user_list(self, users: list[str]) -> None:
        if self._on_user_list is not None:
            self._on_user_list(users)
            return
        formatted_users = ", ".join(str(user) for user in users) if users else "No users online"
        print(f"Online users: {formatted_users}")

    def _emit_error(self, code: str, message: str, details: str) -> None:
        if self._on_error is not None:
            self._on_error(code, message, details)
            return

        if details:
            print(f"[ERROR {code}] {message} - {details}")
            return
        print(f"[ERROR {code}] {message}")

    def _emit_disconnect(self, reason: str) -> None:
        if self._on_disconnect is not None:
            self._on_disconnect(reason)

    def connect_tls_socket(self) -> None:
        """Establish a TCP connection and wrap it with TLS."""
        raw_socket = socket.create_connection((self.host, self.port))
        self._socket = self._ssl_context.wrap_socket(raw_socket, server_hostname=self.host)
        self._running.set()
        self._authenticated = False
        self._exit_sent = False
        self._receive_buffer = ""
        self._pending_raw_messages = []

    def connect_to_server(self) -> bool:
        """Connect, perform handshake/auth, and start receiver thread."""
        try:
            self.connect_tls_socket()
        except (OSError, ssl.SSLError, ValueError) as exc:
            self._emit_status(f"Failed to connect: {exc}")
            self.close()
            return False

        if not self.receive_handshake():
            self.close()
            return False

        if not self.send_auth_request():
            self.close()
            return False

        self.start_receiver_thread()
        return True

    def disconnect_from_server(self) -> None:
        """Disconnect from server and release socket resources."""
        self.close()

    def receive_handshake(self) -> bool:
        """Receive and validate initial server handshake."""
        payload = self.receive_single_payload()
        if payload is None:
            self._emit_status("Server closed the connection before handshake.")
            return False

        try:
            ensure_message_type(payload, MESSAGE_TYPE_HANDSHAKE)
        except ProtocolError as exc:
            self._emit_status(f"Invalid handshake: {exc}")
            return False

        version = payload.get("version", "oops no ver")
        server_name = payload.get("server_name", "weird server name")
        self._emit_status(f"Connected to {server_name} (protocol {version}).")
        return True

    def send_auth_request(self) -> bool:
        """Send credentials and wait for authentication response."""
        auth_payload = build_auth_message(self.username, self.password)
        self.send_payload(auth_payload)

        response_payload = self.receive_single_payload()
        if response_payload is None:
            self._emit_status("Connection closed during authentication.")
            self._authenticated = False
            return False

        try:
            ensure_message_type(response_payload, MESSAGE_TYPE_AUTH_RESPONSE)
        except ProtocolError as exc:
            self._emit_status(f"INever seen that response: {exc}")
            self._authenticated = False
            return False

        success = bool(response_payload.get("success"))
        message = str(response_payload.get("message", ""))
        self._authenticated = success
        self._emit_status(message)
        return success

    def start_receiver_thread(self) -> None:
        """Start background receive loop."""
        if self._receiver_thread is not None and self._receiver_thread.is_alive():
            return
        self._receiver_thread = threading.Thread(target=self.receive_messages_loop, daemon=True)
        self._receiver_thread.start()

    def read_console_input_loop(self) -> None:
        """Interactive sender loop.

        Commands:
        /send <recipient> <message>
        /list
        /exit
        /help
        """
        self.print_help()

        while self._running.is_set():
            try:
                user_input = input("> ").strip()
            except (EOFError, KeyboardInterrupt):
                self._emit_status("\nExit requested.")
                break

            if not user_input:
                continue

            command, args = self.parse_local_command(user_input)

            if command == "send":
                recipient, message_body = args
                self.send_chat(recipient, message_body)
                continue

            if command == "list":
                self.request_user_list()
                continue

            if command == "help":
                self.print_help()
                continue

            if command == "exit":
                break

            if command == "raw":
                raw_text = args[0]
                if self._last_recipient is None:
                    self._emit_status("Use /send <recipient> <message> first to choose a recipient.")
                else:
                    self.send_chat(self._last_recipient, raw_text)
                continue

            self._emit_status(f"Unknown command: {user_input}")

    def parse_local_command(self, user_input: str) -> tuple[str, tuple[Any, ...]]:
        """Parse local CLI command into a simple command tuple."""
        if user_input == "/exit":
            return "exit", ()

        if user_input == "/list":
            return "list", ()

        if user_input == "/help":
            return "help", ()

        if user_input.startswith("/send "):
            parts = user_input.split(" ", 2)
            if len(parts) < 3:
                return "invalid", ()
            return "send", (parts[1], parts[2])

        if user_input.startswith("/"):
            return "unknown", ()

        return "raw", (user_input,)

    def send_chat(self, recipient: str, body: str) -> bool:
        """Build and send one chat payload."""
        normalized_recipient = normalize_username(recipient)
        if not normalized_recipient:
            self._emit_status("Recipient cannot be empty.")
            return False

        if is_broadcast_recipient(normalized_recipient):
            # Keep the recipient keyword canonical so all clients validate the
            # same sender-provided hash input for broadcast messages.
            normalized_recipient = BROADCAST_RECIPIENT

        timestamp = self.current_timestamp_iso()
        message_hash = compute_chat_message_hash(self.username, normalized_recipient, body, timestamp)

        chat_payload = build_chat_message(
            sender=self.username,
            recipient=normalized_recipient,
            body=body,
            timestamp=timestamp,
            message_hash=message_hash,
        )

        try:
            self.send_payload(chat_payload)
            self._last_recipient = normalized_recipient
            return True
        except OSError:
            self._emit_status("Failed to send message: connection lost.")
            self._running.clear()
            self._authenticated = False
            return False

    def send_message_to_recipient(self, recipient: str, body: str) -> bool:
        """UI-friendly alias for sending one message to a recipient."""
        return self.send_chat(recipient=recipient, body=body)

    def request_user_list(self) -> bool:
        """Request current online user list from server."""
        payload = build_user_list_request_message()
        try:
            self.send_payload(payload)
            return True
        except OSError:
            self._emit_status("Failed to request user list: connection lost.")
            self._running.clear()
            self._authenticated = False
            return False

    def receive_messages_loop(self) -> None:
        """Continuously receive and process server messages."""
        while self._running.is_set():
            payload = self.receive_single_payload()
            if payload is None:
                disconnect_reason = "Server disconnected."
                self._emit_status(disconnect_reason)
                self.close()
                self._emit_disconnect(disconnect_reason)
                break

            self.process_incoming_message(payload)

    def process_incoming_message(self, payload: dict[str, Any]) -> None:
        """Dispatch payload to focused handlers by message type."""
        message_type = payload.get("type")

        if message_type == MESSAGE_TYPE_CHAT:
            self.on_chat_message(payload)
            return

        if message_type == MESSAGE_TYPE_USER_LIST:
            self.on_user_list(payload)
            return

        if message_type == MESSAGE_TYPE_ERROR:
            self.on_error_message(payload)
            return

        if message_type == MESSAGE_TYPE_AUTH_RESPONSE:
            message = payload.get("message", "")
            self._emit_status(f"[AUTH] {message}")
            return

        self._emit_status(f"Received unsupported message type: {message_type}")

    def is_local_or_broadcast_recipient(self, recipient: str) -> bool:
        """Return True when a chat payload is targeted to this client instance."""
        return recipient == self.username or is_broadcast_recipient(recipient)

    def on_chat_message(self, payload: dict[str, Any]) -> None:
        """Validate integrity and display incoming chat message."""
        try:
            sender, recipient, body, timestamp, provided_hash = extract_chat_fields(payload)
        except ProtocolError as exc:
            self._emit_status(f"Invalid chat message: {exc}")
            return

        normalized_sender = normalize_username(sender)
        normalized_recipient = normalize_username(recipient)

        if not self.is_local_or_broadcast_recipient(normalized_recipient):
            self._emit_status("Received a message not addressed to this client; ignoring.")
            return

        is_integrity_valid = verify_chat_message_hash(
            normalized_sender,
            normalized_recipient,
            body,
            timestamp,
            provided_hash,
        )
        if not is_integrity_valid:
            self._emit_status("Message integrity compromised: payload discarded.")
            return

        self._emit_chat(normalized_sender, body, timestamp)
        self._last_recipient = normalized_sender

    def on_user_list(self, payload: dict[str, Any]) -> None:
        """Display online users from server."""
        users = payload.get("users", [])
        if not isinstance(users, list):
            self._emit_status("Received invalid user list payload.")
            return

        normalized_users = [str(user) for user in users]
        self._emit_user_list(normalized_users)

    def on_error_message(self, payload: dict[str, Any]) -> None:
        """Display structured error payload."""
        code = payload.get("code", "unknown")
        message = payload.get("message", "Unknown error")
        details = payload.get("details", "")
        self._emit_error(str(code), str(message), str(details))

    def pop_next_raw_message(self) -> str | None:
        """Read the next newline-delimited raw JSON message from socket stream."""
        if self._pending_raw_messages:
            return self._pending_raw_messages.pop(0)

        if self._socket is None:
            return None

        while self._running.is_set():
            incoming_bytes = self._socket.recv(self.buffer_size)
            if not incoming_bytes:
                return None

            self._receive_buffer += incoming_bytes.decode("utf-8")
            completed_messages, self._receive_buffer = extract_complete_messages(self._receive_buffer)
            if not completed_messages:
                continue

            next_message = completed_messages.pop(0)
            self._pending_raw_messages.extend(completed_messages)
            return next_message

        return None

    def receive_single_payload(self) -> dict[str, Any] | None:
        """Pop one payload from socket stream and parse protocol JSON."""
        while True:
            raw_message = self.pop_next_raw_message()
            if raw_message is None:
                return None

            try:
                return parse_message(raw_message)
            except ProtocolError as exc:
                self._emit_status(f"Received malformed payload: {exc}")

    def send_payload(self, payload: dict[str, Any]) -> None:
        """Send one payload with thread-safe writes."""
        if self._socket is None:
            raise OSError("Socket is not connected.")

        wire_message = to_wire_message(payload)
        encoded = wire_message.encode("utf-8")

        with self._send_lock:
            self._socket.sendall(encoded)

    def send_exit(self, reason: str = "user_disconnect") -> None:
        """Send exit command at most once."""
        if self._socket is None or self._exit_sent:
            return

        exit_payload = build_exit_message(self.username, reason)
        try:
            self.send_payload(exit_payload)
        except OSError:
            pass
        self._exit_sent = True

    def close(self) -> None:
        """Close socket and stop background thread."""
        self.send_exit(reason="client_shutdown")
        self._running.clear()
        self._authenticated = False

        if self._socket is not None:
            try:
                self._socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

        if self._receiver_thread is not None and self._receiver_thread.is_alive():
            if threading.current_thread() is not self._receiver_thread:
                self._receiver_thread.join(timeout=1.0)

    @staticmethod
    def current_timestamp_iso() -> str:
        """Return UTC timestamp in ISO-8601 format."""
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    @staticmethod
    def print_help() -> None:
        print("Commands:")
        print("  /send <recipient> <message>   Send a message")
        print("     Use recipient '@a' to broadcast to all connected clients")
        print("  /list                         List online users")
        print("  /help                         Show commands")
        print("  /exit                         Disconnect")


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secure chat client")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Server host")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Server port")
    parser.add_argument("--username", help="Username for authentication")
    parser.add_argument("--password", help="Password for authentication")
    parser.add_argument("--ca-cert", default="cert.pem", help="Path to server CA cert")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS cert verification for localhost demo")
    parser.add_argument("--buffer-size", type=int, default=DEFAULT_BUFFER_SIZE, help="Receive buffer size")
    return parser.parse_args()


def resolve_credentials(args: argparse.Namespace) -> tuple[str, str]:
    username = args.username or input("Username: ").strip()
    password = args.password or getpass.getpass("Password: ")
    return username, password


def resolve_ca_path(args: argparse.Namespace) -> str | None:
    if args.insecure:
        return None
    return args.ca_cert


def main() -> None:
    args = parse_arguments()
    username, password = resolve_credentials(args)

    client = SecureChatClient(
        host=args.host,
        port=args.port,
        username=username,
        password=password,
        buffer_size=args.buffer_size,
        ca_cert_file=resolve_ca_path(args),
        insecure_localhost=args.insecure,
    )

    try:
        if not client.connect_to_server():
            return
        client.read_console_input_loop()
    finally:
        client.close()


if __name__ == "__main__":
    main()
