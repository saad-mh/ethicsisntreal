from __future__ import annotations

import logging
import unittest

from client import BROADCAST_RECIPIENT, SecureChatClient
from crypto_utils import compute_chat_message_hash
from message_protocol import build_chat_message
from registry import ClientRegistry
from server import SecureChatServer, is_broadcast_recipient


class ServerBroadcastRoutingTests(unittest.TestCase):
    def build_server_stub(self) -> tuple[SecureChatServer, list[tuple[object, dict[str, str]]]]:
        server = object.__new__(SecureChatServer)
        server._registry = ClientRegistry()
        server._logger = logging.getLogger("test_secure_chat_server")

        sent_payloads: list[tuple[object, dict[str, str]]] = []

        def fake_send_payload(client_socket: object, payload: dict[str, str]) -> None:
            sent_payloads.append((client_socket, payload))

        def fake_cleanup_disconnected_client(username: str) -> None:
            server._registry.remove_client(username)

        server.send_payload = fake_send_payload
        server.cleanup_disconnected_client = fake_cleanup_disconnected_client
        return server, sent_payloads

    def test_is_broadcast_recipient_detects_keyword(self) -> None:
        self.assertTrue(is_broadcast_recipient("@a"))
        self.assertTrue(is_broadcast_recipient(" @A "))
        self.assertFalse(is_broadcast_recipient("bob"))

    def test_route_message_to_recipient_broadcast_excludes_sender(self) -> None:
        server, sent_payloads = self.build_server_stub()

        sender_socket = object()
        bob_socket = object()
        carol_socket = object()

        server._registry.register_client("alice", sender_socket)
        server._registry.register_client("bob", bob_socket)
        server._registry.register_client("carol", carol_socket)

        timestamp = "2026-04-08T10:30:00Z"
        message_hash = compute_chat_message_hash("alice", BROADCAST_RECIPIENT, "hello everyone", timestamp)
        delivered = server.route_message_to_recipient(
            sender="alice",
            recipient=BROADCAST_RECIPIENT,
            body="hello everyone",
            timestamp=timestamp,
            message_hash=message_hash,
        )

        self.assertTrue(delivered)
        self.assertEqual(len(sent_payloads), 2)

        delivered_sockets = {sent_socket for sent_socket, _ in sent_payloads}
        self.assertNotIn(sender_socket, delivered_sockets)
        self.assertIn(bob_socket, delivered_sockets)
        self.assertIn(carol_socket, delivered_sockets)

        for _, payload in sent_payloads:
            self.assertEqual(payload["sender"], "alice")
            self.assertEqual(payload["recipient"], BROADCAST_RECIPIENT)
            self.assertEqual(payload["body"], "hello everyone")
            self.assertEqual(payload["timestamp"], timestamp)
            self.assertEqual(payload["hash"], message_hash)

    def test_route_message_to_recipient_single_user(self) -> None:
        server, sent_payloads = self.build_server_stub()

        bob_socket = object()
        server._registry.register_client("bob", bob_socket)

        timestamp = "2026-04-08T10:30:00Z"
        message_hash = compute_chat_message_hash("alice", "bob", "hello bob", timestamp)
        delivered = server.route_message_to_recipient(
            sender="alice",
            recipient="bob",
            body="hello bob",
            timestamp=timestamp,
            message_hash=message_hash,
        )

        self.assertTrue(delivered)
        self.assertEqual(len(sent_payloads), 1)
        sent_socket, payload = sent_payloads[0]
        self.assertIs(sent_socket, bob_socket)
        self.assertEqual(payload["recipient"], "bob")

    def test_route_message_to_recipient_broadcast_returns_false_without_targets(self) -> None:
        server, _ = self.build_server_stub()
        server._registry.register_client("alice", object())

        timestamp = "2026-04-08T10:30:00Z"
        message_hash = compute_chat_message_hash("alice", BROADCAST_RECIPIENT, "hello", timestamp)

        delivered = server.route_message_to_recipient(
            sender="alice",
            recipient=BROADCAST_RECIPIENT,
            body="hello",
            timestamp=timestamp,
            message_hash=message_hash,
        )

        self.assertFalse(delivered)


class ClientBroadcastTests(unittest.TestCase):
    def build_client_with_collectors(self) -> tuple[SecureChatClient, list[str], list[tuple[str, str, str]]]:
        status_events: list[str] = []
        chat_events: list[tuple[str, str, str]] = []

        client = SecureChatClient(
            host="127.0.0.1",
            port=5000,
            username="bob",
            password="dummy",
            buffer_size=4096,
            ca_cert_file=None,
            insecure_localhost=True,
            on_status=status_events.append,
            on_chat=lambda sender, body, timestamp: chat_events.append((sender, body, timestamp)),
        )
        return client, status_events, chat_events

    def test_on_chat_message_accepts_broadcast_payload(self) -> None:
        client, status_events, chat_events = self.build_client_with_collectors()

        timestamp = "2026-04-08T10:30:00Z"
        message_hash = compute_chat_message_hash("alice", BROADCAST_RECIPIENT, "team update", timestamp)
        payload = build_chat_message(
            sender="alice",
            recipient=BROADCAST_RECIPIENT,
            body="team update",
            timestamp=timestamp,
            message_hash=message_hash,
        )

        client.on_chat_message(payload)

        self.assertEqual(status_events, [])
        self.assertEqual(chat_events, [("alice", "team update", timestamp)])

    def test_on_chat_message_ignores_other_recipient(self) -> None:
        client, status_events, chat_events = self.build_client_with_collectors()

        timestamp = "2026-04-08T10:30:00Z"
        message_hash = compute_chat_message_hash("alice", "carol", "private", timestamp)
        payload = build_chat_message(
            sender="alice",
            recipient="carol",
            body="private",
            timestamp=timestamp,
            message_hash=message_hash,
        )

        client.on_chat_message(payload)

        self.assertEqual(chat_events, [])
        self.assertTrue(status_events)
        self.assertIn("not addressed", status_events[-1].lower())


if __name__ == "__main__":
    unittest.main()
