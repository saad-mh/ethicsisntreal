import unittest

from message_protocol import (
    MESSAGE_TYPE_AUTH,
    MESSAGE_TYPE_CHAT,
    ProtocolError,
    build_auth_message,
    build_chat_message,
    extract_auth_fields,
    extract_chat_fields,
    extract_complete_messages,
    parse_message,
    to_wire_message,
)


class ProtocolTests(unittest.TestCase):
    def test_build_and_parse_auth_message(self) -> None:
        payload = build_auth_message("alice", "1234")
        self.assertEqual(payload["type"], MESSAGE_TYPE_AUTH)

        wire = to_wire_message(payload)
        raw_messages, remaining = extract_complete_messages(wire)
        self.assertEqual(remaining, "")
        self.assertEqual(len(raw_messages), 1)

        parsed = parse_message(raw_messages[0])
        username, password = extract_auth_fields(parsed)
        self.assertEqual(username, "alice")
        self.assertEqual(password, "1234")

    def test_extract_complete_messages_partial_buffer(self) -> None:
        first = '{"type":"PING"}\n{"type":"PONG"'
        complete, buffer = extract_complete_messages(first)
        self.assertEqual(complete, ['{"type":"PING"}'])
        self.assertEqual(buffer, '{"type":"PONG"')

        second = buffer + '}\n'
        complete, buffer = extract_complete_messages(second)
        self.assertEqual(complete, ['{"type":"PONG"}'])
        self.assertEqual(buffer, "")

    def test_parse_message_rejects_malformed_json(self) -> None:
        with self.assertRaises(ProtocolError):
            parse_message('{"type": "CHAT"')

    def test_extract_chat_fields(self) -> None:
        payload = build_chat_message(
            sender="alice",
            recipient="bob",
            body="hello",
            timestamp="2026-04-08T10:30:00Z",
            message_hash="abc123",
        )
        self.assertEqual(payload["type"], MESSAGE_TYPE_CHAT)

        sender, recipient, body, timestamp, message_hash = extract_chat_fields(payload)
        self.assertEqual(sender, "alice")
        self.assertEqual(recipient, "bob")
        self.assertEqual(body, "hello")
        self.assertEqual(timestamp, "2026-04-08T10:30:00Z")
        self.assertEqual(message_hash, "abc123")

    def test_extract_chat_fields_missing_field(self) -> None:
        payload = {
            "type": MESSAGE_TYPE_CHAT,
            "sender": "alice",
            "recipient": "bob",
            "body": "hello",
            "timestamp": "2026-04-08T10:30:00Z",
        }
        with self.assertRaises(ProtocolError):
            extract_chat_fields(payload)


if __name__ == "__main__":
    unittest.main()
